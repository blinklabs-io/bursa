import { useState, useEffect } from "react";
import type { MouseEvent } from "react";
import type { PoolDirectoryResponse, PoolInfo, PoolSort } from "../api/types";
import { getPoolDirectory } from "../api/client";
import { Card } from "../components/Card";
import { Input } from "../components/Input";
import { Button } from "../components/Button";
import { Table } from "../components/Table";
import { CopyButton } from "../components/CopyButton";
import { ExplorerLink } from "../components/ExplorerLink";
import { formatAda, shortId } from "../format";
import { errorMessage } from "../errorMessage";
import { Select } from "../components/Select";

// Debounce for the search box so each keystroke doesn't fire a request.
const SEARCH_DEBOUNCE_MS = 250;

// Percent display for a fraction (0.02 → "2.0%"). Non-finite/absent → "—".
function pct(fraction: number): string {
  if (!Number.isFinite(fraction)) return "—";
  return `${(fraction * 100).toFixed(1)}%`;
}

const POOL_COLUMNS = [
  { key: "pool", label: "Pool" },
  { key: "margin", label: "Margin" },
  { key: "fixed_cost", label: "Fixed cost (ADA/epoch)" },
  { key: "pledge", label: "Pledge (ADA)" },
  { key: "live_stake", label: "Live stake (ADA)" },
  { key: "active_stake", label: "Active stake (ADA)" },
  { key: "saturation", label: "Saturation" },
  { key: "actions", label: "" },
];

// The desktop webview has no tab strip, so target="_blank" cannot open a site
// there. Same handoff as ExplorerLink: the webview bridge when it is present,
// otherwise a new browser tab.
function openPoolWebsite(event: MouseEvent<HTMLAnchorElement>, url: string) {
  event.preventDefault();
  if (typeof window.bursaOpenExternal === "function") {
    window.bursaOpenExternal(url);
    return;
  }
  window.open(url, "_blank", "noopener,noreferrer");
}

function PoolIdentity({ pool, network }: { pool: PoolInfo; network: string }) {
  const metadata = pool.metadata?.verified_by_node && pool.metadata.name && pool.metadata.ticker ? pool.metadata : null;
  let homepage: string | undefined;
  if (metadata?.homepage) {
    try {
      const url = new URL(metadata.homepage);
      if ((url.protocol === "https:" || url.protocol === "http:") && url.hostname && !url.username && !url.password) homepage = metadata.homepage;
    } catch { /* An unavailable website does not hide the verified pool identity. */ }
  }
  return (
    <div className="pool-identity">
      {metadata ? <>
        <div className="pool-name"><strong><bdi>{metadata.ticker}</bdi></strong><span><bdi>{metadata.name}</bdi></span></div>
        <small className="helper-text">Verified by your node</small>
      </> : <small className="muted">Metadata unavailable</small>}
      <span className="pool-id-cell" dir="ltr">
        <code>{shortId(pool.pool_id)}</code>
        <ExplorerLink network={network} kind="pool" id={pool.pool_id} />
      </span>
      {metadata && <details className="pool-metadata-details">
        <summary>About {metadata.ticker}</summary>
        {metadata.description && <p><bdi>{metadata.description}</bdi></p>}
        {homepage && <a href={homepage} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer" onClick={(event) => openPoolWebsite(event, homepage)}>Pool website</a>}
        <p className="helper-text">Metadata hash</p>
        <code className="pool-metadata-hash" dir="ltr">{metadata.hash}</code>
      </details>}
    </div>
  );
}

interface PoolDirectoryProps {
  network: string;
  // Hands a chosen pool to the delegation form. Optional so the directory can
  // still be rendered on its own as a pure browser.
  onDelegate?: (poolId: string) => void;
}

// PoolDirectory is the browse/search view for the stake pools the embedded
// node has indexed. Data comes entirely from the local node (no external
// service), so it needs no consent gate. Choosing a pool hands it to the
// delegation form; it does not itself submit anything.
export function PoolDirectory({ network, onDelegate }: PoolDirectoryProps) {
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<PoolSort>("ticker");
  const [revision, setRevision] = useState(0);
  const [page, setPage] = useState(1);
  const [data, setData] = useState<PoolDirectoryResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const q = query.trim();
    let cancelled = false;
    setLoading(true);
    setError(null);
    const timer = setTimeout(() => {
      getPoolDirectory({ q, page, sort })
        .then((d) => {
          if (!cancelled) {
            setData(d);
            setError(null);
          }
        })
        .catch((e) => {
          if (!cancelled) {
            setData(null);
            setError(errorMessage(e));
          }
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query, page, sort, revision]);

  const pools = data?.pools ?? [];
  const count = data?.count ?? 0;
  const total = data?.total ?? 0;
  const pageCount = count > 0 ? Math.ceil(total / count) : 1;
  const hasPrev = page > 1;
  const hasNext = page < pageCount;

  const rows = pools.map((p) => {
    return {
      pool: <PoolIdentity key={p.pool_id} pool={p} network={network} />,
      margin: pct(p.margin_cost),
      fixed_cost: formatAda(p.fixed_cost),
      active_stake: formatAda(p.active_stake),
      pledge: formatAda(p.declared_pledge),
      live_stake: formatAda(p.live_stake),
      saturation: <span className="pool-saturation"><span>{pct(p.live_saturation)}</span>{Number.isFinite(p.live_saturation) && <meter min={0} max={100} value={Math.min(100, Math.max(0, p.live_saturation * 100))} aria-valuenow={Math.min(100, Math.max(0, p.live_saturation * 100))} aria-label={`Saturation for ${p.pool_id}`} />}{p.live_saturation >= 1 && <small>Fully saturated</small>}</span>,
      actions: (
        <span className="row-actions">
          {onDelegate && (
            <Button variant="ghost" disabled={loading} onClick={() => onDelegate(p.pool_id)}>
              Delegate
            </Button>
          )}
          <CopyButton key={p.pool_id} value={p.pool_id} aria-label={`Copy pool id ${p.pool_id}`} />
        </span>
      ),
    };
  });

  return (
    <div className="pool-directory">
      <Card title="Stake pool directory">
        <p className="helper-text">
          Browse and search stake pools your embedded node has indexed. Names and tickers
          come from metadata your node has fetched and hash-verified. Pool browsing
          contacts your local node only.
        </p>

        <div className="pool-directory-controls">
          <div>
            <label className="field-label" htmlFor="pool-search">Search by pool ID, ticker or name</label>
            <Input
              id="pool-search"
              type="text"
              placeholder="pool1…, ticker or pool name"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <div>
            <label className="field-label" htmlFor="pool-sort">Sort pools</label>
            <Select id="pool-sort" value={sort} options={[
              { value: "ticker", label: "Ticker" },
              { value: "name", label: "Pool name" },
              { value: "pool_id", label: "Pool ID" },
            ]} onChange={(event) => {
              const value = event.target.value;
              if (value === "ticker" || value === "name" || value === "pool_id") {
                setSort(value);
                setPage(1);
              }
            }} />
          </div>
        </div>

        {error && (
          <p role="alert" className="error-text">
            {error}
          </p>
        )}

        {loading && !data ? (
          <p className="muted">Reading pools from the local node…</p>
        ) : error && !data ? (
          <Button variant="ghost" onClick={() => setRevision((value) => value + 1)}>Retry pool directory</Button>
        ) : rows.length === 0 ? (
          <p className="muted">
            {query.trim() ? "No pools match your search." : "No pools found."}
          </p>
        ) : (
          <>
            <Table columns={POOL_COLUMNS} rows={rows} />
            <div className="pager">
              <Button
                variant="ghost"
                disabled={loading || !hasPrev}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <span className="muted">
                Page {page} of {pageCount} · {total} pool{total === 1 ? "" : "s"}
              </span>
              <Button
                variant="ghost"
                disabled={loading || !hasNext}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
