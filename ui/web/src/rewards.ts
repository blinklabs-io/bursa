import type { RewardEntry } from "./api/types";

interface EpochReward {
  epoch: number;
  amount: string;
  scale: number;
}

export interface RewardSummary {
  total: string;
  selectedTotal: string;
  rows: RewardEntry[];
  epochs: EpochReward[];
  invalidCount: number;
}

export function summarizeRewards(entries: RewardEntry[], range: number | null, type: string | null): RewardSummary {
  const valid = entries.filter((entry) => Number.isSafeInteger(entry.epoch) && entry.epoch >= 0 && /^\d{1,80}$/.test(entry.amount));
  const latest = valid.reduce((epoch, entry) => Math.max(epoch, entry.epoch), 0);
  const cutoff = range === null ? 0 : latest - range + 1;
  let total = 0n;
  let selectedTotal = 0n;
  const grouped = new Map<number, bigint>();
  const rows = valid.filter((entry) => {
    const amount = BigInt(entry.amount);
    total += amount;
    if (entry.epoch < cutoff || (type !== null && (entry.type || "unknown") !== type)) return false;
    selectedTotal += amount;
    grouped.set(entry.epoch, (grouped.get(entry.epoch) ?? 0n) + amount);
    return true;
  }).sort((a, b) => b.epoch - a.epoch);
  const epochs = [...grouped].sort(([a], [b]) => a - b);
  const max = epochs.reduce((value, [, amount]) => amount > value ? amount : value, 0n);
  return {
    total: total.toString(),
    selectedTotal: selectedTotal.toString(),
    rows,
    epochs: epochs.map(([epoch, amount]) => ({
      epoch,
      amount: amount.toString(),
      // Only the bounded chart ratio crosses into Number; amounts stay exact.
      scale: max === 0n ? 0 : Number(amount * 1000n / max),
    })),
    invalidCount: entries.length - valid.length,
  };
}
