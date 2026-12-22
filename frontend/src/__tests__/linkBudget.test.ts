import { describe, expect, it } from "vitest";
import reference from "../../../tests/fixtures/link_budget_reference.json";
import { computeLinkBudget } from "../features/telecom/linkBudget";

describe("computeLinkBudget", () => {
  it("matches the reference shared with the Python engine", () => {
    expect(computeLinkBudget(reference.request)).toEqual(reference.result);
  });

  it("refuses an empty or impossible input", () => {
    expect(computeLinkBudget({ ...reference.request, distance_km: 0 })).toBeNull();
    expect(computeLinkBudget({ ...reference.request, tx_power_dbm: Number.NaN })).toBeNull();
  });
});
