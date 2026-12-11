import test from "node:test";
import assert from "node:assert/strict";
import {
  CHRISTMAS_CAMPAIGN_START,
  CHRISTMAS_CAMPAIGN_END,
  CHRISTMAS_CAMPAIGN_REWARD,
  campaignMonthKey,
  splitCampaignSpend
} from "../server/christmas-fair-staging-api.js";

test("campaign window uses exact JST boundaries", () => {
  assert.equal(CHRISTMAS_CAMPAIGN_START, Date.parse("2026-12-11T00:00:00+09:00"));
  assert.equal(CHRISTMAS_CAMPAIGN_END, Date.parse("2027-01-01T00:00:00+09:00"));
  assert.equal(CHRISTMAS_CAMPAIGN_REWARD, 100);
});

test("monthly account key follows Japan Standard Time", () => {
  assert.equal(campaignMonthKey(Date.parse("2026-12-31T14:59:59.999Z")), "2026-12");
  assert.equal(campaignMonthKey(Date.parse("2026-12-31T15:00:00.000Z")), "2027-01");
});

test("campaign bonus is spent before monthly credits", () => {
  assert.deepEqual(splitCampaignSpend(100, 100, 30), {
    christmasUsed: 30,
    monthlyUsed: 0
  });
});

test("monthly credits cover only the amount beyond the campaign bonus", () => {
  assert.deepEqual(splitCampaignSpend(70, 100, 90), {
    christmasUsed: 70,
    monthlyUsed: 20
  });
});

test("spend is rejected when both balances are insufficient", () => {
  assert.throws(
    () => splitCampaignSpend(10, 20, 31),
    (error) => error.code === "INSUFFICIENT_CREDITS"
  );
});

test("invalid spend values are rejected", () => {
  assert.throws(() => splitCampaignSpend(-1, 20, 1), /INVALID_CREDIT_AMOUNT/);
  assert.throws(() => splitCampaignSpend(10, 20, 0), /INVALID_CREDIT_AMOUNT/);
});
