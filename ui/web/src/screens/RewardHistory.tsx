import { useMemo, useState, useId } from "react";
import { useRewards } from "../api/hooks";
import { Table } from "../components/Table";
import { CopyButton } from "../components/CopyButton";
import { ExplorerLink } from "../components/ExplorerLink";
import { formatAda } from "../format";
import { Select } from "../components/Select";
import { Button } from "../components/Button";
import { summarizeRewards } from "../rewards";

interface RewardHistoryProps {
  // Optional so no-prop callers/tests keep working; the app always passes the
  // active wallet's real network so the pool explorer links resolve.
  network?: string;
}

/** Truncate a bech32 pool id for display: first 10 … last 6 chars. */
function truncatePool(id: string): string {
  if (id.length <= 20) return id;
  return id.slice(0, 10) + "…" + id.slice(-6);
}

export function RewardHistory({ network = "preview" }: RewardHistoryProps = {}) {
  const rewards = useRewards();
  const [range, setRange] = useState("all");
  const [type, setType] = useState("all");
  const id = useId();
  const summary = useMemo(() => summarizeRewards(rewards.data?.rewards ?? [], range === "all" ? null : Number(range), type === "all" ? null : type), [rewards.data, range, type]);
  const list = summary.rows;
  const types = [...new Set((rewards.data?.rewards ?? []).map((entry) => entry.type || "unknown"))].sort();
  const filtered = range !== "all" || type !== "all";

  if (rewards.loading) {
    return <p>Loading…</p>;
  }

  if (rewards.error) {
    return (
      <p role="alert" className="error-text">
        {rewards.error.message}
      </p>
    );
  }

  if ((rewards.data?.rewards.length ?? 0) === 0) {
    return (
      <div className="reward-history">
        <p className="muted">No rewards yet</p>
        {rewards.data?.provisional && rewards.data.note && (
          <p className="helper-text">{rewards.data.note}</p>
        )}
      </div>
    );
  }

  const columns = [
    { key: "epoch", label: "Epoch" },
    { key: "amount", label: "Reward" },
    { key: "type", label: "Type" },
    { key: "pool", label: "Pool" },
  ];

  const rows = list.map((r) => ({
    epoch: r.epoch,
    amount: <span className="mono">{formatAda(r.amount)} ADA</span>,
    type: r.type ? r.type : <span className="muted">—</span>,
    pool: r.pool_id ? (
      <span className="hash-cell">
        <span className="mono">{truncatePool(r.pool_id)}</span>
        <CopyButton value={r.pool_id} ariaLabel="Copy pool ID" />
        <ExplorerLink
          network={network}
          kind="pool"
          id={r.pool_id}
          label={`View pool ${truncatePool(r.pool_id)} on block explorer`}
        />
      </span>
    ) : (
      <span className="muted">—</span>
    ),
  }));

  const chartEpochs = summary.epochs.slice(-30);

  return (
    <div className="reward-history">
      <div className="reward-summary">
        <span className="field-label">Total rewards</span>
        <span className="total-accent mono">{formatAda(summary.total)} ADA</span>
      </div>

      <div className="reward-filters">
        <div>
          <label className="field-label" htmlFor={`${id}-range`}>Epoch range</label>
          <Select id={`${id}-range`} value={range} onChange={(event) => setRange(event.target.value)} options={[
            { value: "all", label: "All epochs" },
            { value: "10", label: "Latest 10 epochs" },
            { value: "30", label: "Latest 30 epochs" },
          ]} />
        </div>
        <div>
          <label className="field-label" htmlFor={`${id}-type`}>Reward type</label>
          <Select id={`${id}-type`} value={type} onChange={(event) => setType(event.target.value)} options={[
            { value: "all", label: "All types" },
            ...types.map((value) => ({ value, label: value === "unknown" ? "Unspecified" : value.charAt(0).toUpperCase() + value.slice(1) })),
          ]} />
        </div>
        {filtered && <Button variant="ghost" onClick={() => { setRange("all"); setType("all"); }}>Reset filters</Button>}
      </div>
      <p className="helper-text">Ranges end at the latest epoch reported by your node. Missing epochs are omitted.</p>
      {summary.invalidCount > 0 && <p role="status" className="helper-text">{summary.invalidCount} reward record{summary.invalidCount === 1 ? "" : "s"} could not be read. Totals exclude those records.</p>}
      {filtered && <p className="reward-selected">Rewards in view: <strong className="mono">{formatAda(summary.selectedTotal)} ADA</strong></p>}
      {chartEpochs.length > 0 && (
        <figure className="reward-chart" aria-label="Rewards by epoch">
          <figcaption>Rewards by epoch{summary.epochs.length > 30 ? " · latest 30 reported epochs" : ""}</figcaption>
          <ol>
            {chartEpochs.map((entry) => (
              <li key={entry.epoch}>
                <span className="reward-epoch">Epoch {entry.epoch}</span>
                <span className="reward-bar-track" aria-hidden="true"><span className="reward-bar" style={{ width: `${entry.scale / 10}%` }} /></span>
                <span className="mono">{formatAda(entry.amount)} ADA</span>
              </li>
            ))}
          </ol>
        </figure>
      )}
      {rows.length > 0 ? <Table columns={columns} rows={rows} /> : <p className="muted">No rewards match these filters.</p>}

      {rewards.data?.provisional && rewards.data.note && (
        <p className="helper-text">{rewards.data.note}</p>
      )}
    </div>
  );
}
