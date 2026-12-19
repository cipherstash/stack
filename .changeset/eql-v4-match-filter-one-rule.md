---
'@cipherstash/eql': minor
---

**In EQL v4, a match filter follows one rule in every type.** The types are `TextMatch`, `TextSearch` and `TextSearchOre`. Some text cuts no match token: an empty string, one letter, or separators alone.

- **Stored values.** `eql-bindings` now stores such text in `TextMatch` with the empty filter, `"bf": []`, as it does in the two search types. Before, `TextMatch` refused the value. The three types store one filter type, `v4::terms::BloomFilter`. The type `v4::terms::SearchBloomFilter` is removed. No release has it.
- **Queries.** `eql_v4.match_term` over an `eql_v4.query_text_match` operand now raises (`invalid_parameter_value`) when the operand's `bf` is missing, JSON `null` or an empty array. The search query domains already raise this way. So `col @@ $1` raises on such an operand, where it could match the stored values with an empty filter. `eql-bindings` never builds such an operand: it refuses a query of text that cuts no token.

No `@@` query finds a stored empty filter. The empty filter tells anyone who can read the column that the value cuts no token.

The `eql_v3` functions do not change. Only the unreleased `v4` module and the EQL v4 SQL change.
