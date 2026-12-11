// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/blinklabs-io/bursa/internal/kesagent"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/nitro"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
)

func nitroCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "nitro",
		Short: "Run AWS Nitro Enclave signer components",
	}
	command.AddCommand(nitroEnclaveCommand(), nitroProxyCommand())
	return command
}

func nitroEnclaveCommand() *cobra.Command {
	var signerPort, kmsProxyPort uint32
	var serverCertFile, serverKeyFile, clientCAFile, provisionAuthorityFile, signerAuthorityFile string
	var requireHybridTLS bool
	var profiles []string
	command := &cobra.Command{
		Use:   "enclave",
		Short: "Run the measured pool-cold signing workload",
		RunE: func(command *cobra.Command, _ []string) error {
			provisionAuthority, err := readFixedHexFile(
				provisionAuthorityFile,
				"provisioning authority public key",
				ed25519.PublicKeySize,
				mldsa65.PublicKeySize,
			)
			if err != nil {
				return err
			}
			signerAuthority, err := readFixedHexFile(
				signerAuthorityFile,
				"signer authority public key",
				ed25519.PublicKeySize,
				mldsa65.PublicKeySize,
			)
			if err != nil {
				return err
			}
			if bytes.Equal(provisionAuthority, signerAuthority) {
				return errors.New(
					"provisioning and signer authorities must differ",
				)
			}
			serverOptions, err := nitro.RPCServerOptions(
				nitro.RPCServerTLSConfig{
					CertificateFile:  serverCertFile,
					KeyFile:          serverKeyFile,
					ClientCAFile:     clientCAFile,
					RequireHybridTLS: requireHybridTLS,
				},
			)
			if err != nil {
				return fmt.Errorf(
					"configure signer RPC authentication: %w",
					err,
				)
			}
			ctx, stop := signal.NotifyContext(
				command.Context(),
				syscall.SIGINT,
				syscall.SIGTERM,
			)
			defer stop()
			recipient, err := nitro.NewNSMRecipient()
			if err != nil {
				return err
			}
			service, err := nitro.NewService(
				recipient,
				nitro.NewAWSKMSFactory(
					nitro.NewKMSProxyHTTPClient(kmsProxyPort),
				),
				provisionAuthority,
				signerAuthority,
				profiles...,
			)
			if err != nil {
				return err
			}
			listener, err := nitro.ListenVsock(signerPort)
			if err != nil {
				return fmt.Errorf("listen for signer RPC: %w", err)
			}
			defer listener.Close() //nolint:errcheck // Serve reports listener failures
			server := grpc.NewServer(serverOptions...)
			nitro.RegisterRPCServer(server, service)
			errCh := make(chan error, 1)
			go func() { errCh <- server.Serve(listener) }()
			select {
			case <-ctx.Done():
				server.GracefulStop()
				return nil
			case err := <-errCh:
				return err
			}
		},
	}
	command.Flags().
		Uint32Var(&signerPort, "signer-port", nitro.DefaultSignerPort, "enclave gRPC vsock port")
	command.Flags().
		Uint32Var(&kmsProxyPort, "kms-proxy-port", nitro.DefaultKMSProxyPort, "parent KMS proxy vsock port")
	command.Flags().
		StringVar(&serverCertFile, "server-cert-file", "", "enclave RPC server certificate PEM")
	command.Flags().
		StringVar(&serverKeyFile, "server-key-file", "", "owner-only enclave RPC server key PEM")
	command.Flags().
		StringVar(&clientCAFile, "client-ca-file", "", "CA PEM authorized to issue proxy client certificates")
	command.Flags().
		StringVar(&provisionAuthorityFile, "provision-authority-file", "", "hex Ed25519 or ML-DSA-65 public key authorized to approve provisioning")
	command.Flags().
		StringVar(&signerAuthorityFile, "signer-authority-file", "", "hex Ed25519 or ML-DSA-65 public key authorized to submit signing requests")
	command.Flags().
		StringArrayVar(&profiles, "profile", nil, "serve this profile, repeatable, at most 8, names of 1 to 32 letters, digits and ._@-; each profile has its own counter state under the one key, requests without a profile are refused, and a sealed state holding the unprofiled scope or another profile is refused (without --profile, the enclave serves only unprofiled requests)")
	command.Flags().
		BoolVar(&requireHybridTLS, "require-hybrid-tls", false, "offer only X25519MLKEM768 on the RPC listener and refuse a client without it; a TLS-terminating proxy in the path breaks it")
	_ = command.MarkFlagRequired("provision-authority-file")
	_ = command.MarkFlagRequired("signer-authority-file")
	return command
}

func nitroProxyCommand() *cobra.Command {
	var (
		socket, socketMode                   string
		region, kmsKeyID, secretID           string
		enclaveCAFile, clientCertFile        string
		clientKeyFile, enclaveServerName     string
		provisionAuthorizationFile           string
		enclaveCID, signerPort, kmsProxyPort uint32
		provision, requireHybridTLS          bool
	)
	command := &cobra.Command{
		Use:   "proxy",
		Short: "Run the untrusted host proxy for a Nitro enclave",
		RunE: func(command *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(
				command.Context(),
				syscall.SIGINT,
				syscall.SIGTERM,
			)
			defer stop()
			if !filepath.IsAbs(socket) || region == "" || secretID == "" ||
				enclaveCID == 0 ||
				(provision && (kmsKeyID == "" || provisionAuthorizationFile == "")) {
				return errors.New(
					"absolute --socket, --region, --secret-id, and provisioning --kms-key-id and --provision-authorization-file are required",
				)
			}
			mode, err := parseSocketMode(socketMode)
			if err != nil {
				return err
			}
			if err := validateServiceSocketMode(mode); err != nil {
				return err
			}
			var provisionAuthorization []byte
			if provision {
				authorization, err := readFixedHexFile(
					provisionAuthorizationFile,
					"provisioning authorization",
					ed25519.SignatureSize,
					mldsa65.SignatureSize,
				)
				if err != nil {
					return err
				}
				provisionAuthorization = authorization
			}
			dialOptions, err := nitro.RPCDialOptions(nitro.RPCClientTLSConfig{
				CertificateFile:  clientCertFile,
				KeyFile:          clientKeyFile,
				RootCAFile:       enclaveCAFile,
				ServerName:       enclaveServerName,
				RequireHybridTLS: requireHybridTLS,
			})
			if err != nil {
				return fmt.Errorf(
					"configure enclave RPC authentication: %w",
					err,
				)
			}
			awsCfg, err := awsconfig.LoadDefaultConfig(
				ctx,
				awsconfig.WithRegion(region),
			)
			if err != nil {
				return fmt.Errorf("load AWS configuration: %w", err)
			}
			awsCredentials, err := awsCfg.Credentials.Retrieve(ctx)
			if err != nil {
				return fmt.Errorf("retrieve temporary AWS credentials: %w", err)
			}
			credentials := nitro.Credentials{
				AccessKeyID:     awsCredentials.AccessKeyID,
				SecretAccessKey: awsCredentials.SecretAccessKey,
				SessionToken:    awsCredentials.SessionToken,
			}

			kmsListener, err := nitro.ListenVsock(kmsProxyPort)
			if err != nil {
				return fmt.Errorf("listen for enclave KMS traffic: %w", err)
			}
			defer kmsListener.Close() //nolint:errcheck // proxy shutdown owns the listener
			proxyErr := make(chan error, 1)
			go func() { proxyErr <- nitro.RunKMSProxy(ctx, kmsListener, region) }()

			dialOptions = append(
				dialOptions,
				grpc.WithContextDialer(
					func(ctx context.Context, _ string) (net.Conn, error) {
						return nitro.DialVsockContext(
							ctx,
							enclaveCID,
							signerPort,
						)
					},
				),
			)
			conn, err := grpc.NewClient(
				"passthrough:///nitro-enclave",
				dialOptions...)
			if err != nil {
				return fmt.Errorf("create enclave client: %w", err)
			}
			defer conn.Close() //nolint:errcheck // command shutdown is already in progress
			client := nitro.NewRPCClient(conn)
			store, err := nitro.NewSecretStore(
				secretsmanager.NewFromConfig(awsCfg),
				secretID,
			)
			if err != nil {
				return err
			}
			if provision {
				if _, err := store.Load(ctx); err == nil {
					return errors.New(
						"refusing to replace an existing wrapped pool-cold key",
					)
				} else if !errors.Is(err, nitro.ErrNoEnvelope) {
					return err
				}
				response, err := client.Provision(ctx, nitro.ProvisionRequest{
					Version: nitro.Protocol, Region: region, Credentials: credentials,
					KMSKeyID: kmsKeyID, Role: backend.KeyTypePool,
					Authorization: provisionAuthorization,
				})
				if err != nil {
					return fmt.Errorf("provision enclave key: %w", err)
				}
				if response.Version != nitro.Protocol {
					return errors.New(
						"enclave returned an unsupported provision version",
					)
				}
				if err := store.Save(ctx, response.Envelope); err != nil {
					return err
				}
			} else {
				envelope, sealedState, err := store.LoadSealed(ctx)
				if err != nil {
					return err
				}
				response, err := client.Reload(ctx, nitro.ReloadRequest{
					Version: nitro.Protocol, Region: region, Credentials: credentials, Envelope: envelope,
					SealedState: sealedState,
				})
				if err != nil {
					return fmt.Errorf("reload enclave key: %w", err)
				}
				if response.Version != nitro.Protocol || !bytes.Equal(response.PublicKey, envelope.PublicKey) {
					return errors.New("enclave reload response does not match stored envelope")
				}
			}

			handler, err := nitro.NewProxyHandler(client, store)
			if err != nil {
				return err
			}
			listener, err := listenPrivateUnix(socket, mode)
			if err != nil {
				return err
			}
			defer func() {
				_ = listener.Close()
				_ = os.Remove(socket)
			}()
			server := &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       30 * time.Second,
			}
			httpErr := make(chan error, 1)
			go func() { httpErr <- server.Serve(listener) }()
			select {
			case <-ctx.Done():
				shutdownCtx, cancel := context.WithTimeout(
					context.Background(),
					10*time.Second,
				)
				defer cancel()
				return server.Shutdown(shutdownCtx)
			case err := <-proxyErr:
				return err
			case err := <-httpErr:
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				return err
			}
		},
	}
	command.Flags().
		StringVar(&socket, "socket", "/run/bursa/nitro.sock", "private Unix socket exposed to bursa signer")
	command.Flags().
		StringVar(&socketMode, "socket-mode", "0600", "octal signer socket mode")
	command.Flags().StringVar(&region, "region", "", "AWS region")
	command.Flags().
		StringVar(&secretID, "secret-id", "", "existing Secrets Manager secret containing the wrapped envelope")
	command.Flags().
		StringVar(&kmsKeyID, "kms-key-id", "", "KMS key ARN (not an alias) used only with --provision")
	command.Flags().
		StringVar(&provisionAuthorizationFile, "provision-authorization-file", "", "hex Ed25519 or ML-DSA-65 authorization for the exact provisioning request")
	command.Flags().
		Uint32Var(&enclaveCID, "enclave-cid", 0, "running enclave CID")
	command.Flags().
		Uint32Var(&signerPort, "signer-port", nitro.DefaultSignerPort, "enclave gRPC vsock port")
	command.Flags().
		Uint32Var(&kmsProxyPort, "kms-proxy-port", nitro.DefaultKMSProxyPort, "host KMS proxy vsock port")
	command.Flags().
		StringVar(&enclaveCAFile, "enclave-ca-file", "", "CA PEM used to authenticate the enclave RPC server")
	command.Flags().
		StringVar(&clientCertFile, "client-cert-file", "", "proxy RPC client certificate PEM")
	command.Flags().
		StringVar(&clientKeyFile, "client-key-file", "", "owner-only proxy RPC client key PEM")
	command.Flags().
		StringVar(&enclaveServerName, "enclave-server-name", "", "DNS name in the enclave RPC server certificate")
	command.Flags().
		BoolVar(&provision, "provision", false, "generate a new key in an existing empty secret")
	command.Flags().
		BoolVar(&requireHybridTLS, "require-hybrid-tls", false, "offer only X25519MLKEM768 to the enclave RPC server and refuse one without it; a TLS-terminating proxy in the path breaks it")
	_ = command.MarkFlagRequired("enclave-cid")
	return command
}

// readFixedHexFile reads a hex file holding exactly one of sizes bytes.
func readFixedHexFile(path, label string, sizes ...int) ([]byte, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", label, err)
	}
	if !slices.Contains(sizes, len(raw)) {
		want := make([]string, len(sizes))
		for i, size := range sizes {
			want[i] = strconv.Itoa(size)
		}
		return nil, fmt.Errorf(
			"%s must be %s bytes, got %d",
			label,
			strings.Join(want, " or "),
			len(raw),
		)
	}
	return raw, nil
}

func listenPrivateUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := validateServiceSocketMode(mode); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, errors.New(
			"refusing to replace an existing Nitro proxy socket",
		)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := kesagent.ListenUnix(path, mode)
	if err != nil {
		return nil, fmt.Errorf("listen on Nitro proxy socket: %w", err)
	}
	return listener, nil
}
