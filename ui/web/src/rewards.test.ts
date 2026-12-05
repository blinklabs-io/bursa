import { summarizeRewards } from "./rewards";
import type { RewardEntry } from "./api/types";

const reward = (epoch: number, amount: string, type = "member"): RewardEntry => ({ epoch, amount, type, pool_id: "pool1example" });

test("groups same-epoch rewards and preserves values beyond Number precision", () => {
  const result = summarizeRewards([reward(500, "9007199254740993"), reward(500, "7", "leader"), reward(501, "1000000")], null, null);
  expect(result.total).toBe("9007199255741000");
  expect(result.epochs.map(({ epoch, amount }) => ({ epoch, amount }))).toEqual([
    { epoch: 500, amount: "9007199254741000" }, { epoch: 501, amount: "1000000" },
  ]);
  expect(result.epochs[0].scale).toBe(1000);
});

test("anchors range to latest reported epoch and keeps gaps distinct from zero", () => {
  const result = summarizeRewards([reward(490, "1"), reward(491, "2"), reward(499, "3"), reward(500, "4", "leader")], 10, "member");
  expect(result.total).toBe("10");
  expect(result.selectedTotal).toBe("5");
  expect(result.rows.map((row) => row.epoch)).toEqual([499, 491]);
  expect(result.epochs.map((row) => row.epoch)).toEqual([491, 499]);
});

test("excludes malformed amounts and epochs with a visible invalid-record count", () => {
  const result = summarizeRewards([reward(1, "10"), reward(2, "bad"), reward(3, "-1"), reward(NaN, "4"), reward(1.5, "5")], null, null);
  expect(result.total).toBe("10");
  expect(result.invalidCount).toBe(4);
  expect(result.rows).toHaveLength(1);
});

test("handles zero rewards and empty filtered results without invalid chart scales", () => {
  const result = summarizeRewards([reward(1, "0")], null, null);
  expect(result.epochs[0].scale).toBe(0);
  expect(summarizeRewards([reward(1, "0")], null, "leader").epochs).toEqual([]);
  expect(summarizeRewards([], null, null).selectedTotal).toBe("0");
});
