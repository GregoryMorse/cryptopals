import assert from "node:assert/strict";
import test from "node:test";
import {money, quoteText, reviewSummary} from "../manimext/studio/transcription.mjs";

test("prices distinguish provider range from reported cost", () => {
  assert.equal(money(.001998), "$0.001998");
  assert.equal(money(null), "unavailable");
  assert.equal(money(Infinity), "unavailable");
  assert.match(quoteText({available: true, minimum_usd: .001998, maximum_usd: .006667}), /estimated/);
  assert.match(quoteText({available: false}), /unavailable/);
});
test("matching chapters still need human pronunciation judgment", () => {
  assert.equal(reviewSummary({flagged_cues: 2, cues: [1, 2, 3]}), "2 / 3 chapters need listening review");
});
