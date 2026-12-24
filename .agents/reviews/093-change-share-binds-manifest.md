# Review 093: change, a share binds the item's manifest (092-B, D-71)

Mode: `change`, this session, no fresh-context reviewer (review 092 had one, and proposed the binding). Scope: §4.12, §7.3, TH-23, D-71, the readers and `share.v1.json`, on `7737203`.

**Answer.** The attack of 092-B is refused with `DECRYPTION_FAILED`. `cc1`, the labels, link values, released vectors and the public API are unchanged. The vector file changed before any release contained it.

## Checked

- **Spec → code → vectors.** The hash is §4.7's, computed with the item record's suite. The generator builds it without the library.
- **Every passage on forged content through links**, and SP-27, which doesn't depend on the binding.
- **Mutations.** Four, each caught: no hash on both sides, the reader alone without it, the ciphertext hashed without its nonce, a wrapped key of the wrong length not wiped.

Not checked: a real browser, DoConvoy. `shareItem`, on its own branch, must pass the item record to `createShare`; its types refuse to compile otherwise.

## Findings

| Id | Kind | Severity | Actors | Disposition | Where |
| --- | --- | --- | --- | --- | --- |
| A | Overclaim | Low | A10 with A2 | **Fixed (edit).** The new text said another link's holder can't show forged content at all. A streamed read still gives chunks forged under the item key before it fails at the end of the part (SP-18 Limit) | §7.3, TH-23, D-71 |

Budget: small, one field in one context.
