package main

import "testing"

func TestEnvBoolStrict(t *testing.T) {
	const key = "BURSA_TEST_ENV_BOOL_STRICT"
	tests := []struct {
		name    string
		value   string
		want    bool
		wantErr bool
	}{
		{name: "unset uses default", value: "", want: false},
		{name: "true", value: "true", want: true},
		{name: "one", value: "1", want: true},
		{name: "false", value: "false", want: false},
		{name: "unparseable refused", value: "yes", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			got, err := envBoolStrict(key, false)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s=%q: got %v, nil; want error", key, tc.value, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s=%q: %v", key, tc.value, err)
			}
			if got != tc.want {
				t.Fatalf("%s=%q: got %v, want %v", key, tc.value, got, tc.want)
			}
		})
	}
}
