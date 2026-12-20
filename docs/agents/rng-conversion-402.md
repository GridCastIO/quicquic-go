# Deterministic RNG conversion tests

## Conditions

The [random number tests](../../internal/utils/rand_test.go) check production `Rand.Int31` and `Rand.Int31n`. For each of 1,000 draws at bound 12345678, `TestRandomNumbers` requires a value greater than or equal to zero and strictly below the bound. Every legal sample must pass, regardless of its average. Entropy quality belongs to `crypto/rand`.

`TestRandomNumberConversions` checks all 14 literal cases from the [accepted brief for issue #402](https://github.com/the-sarge/quic-go-fast/issues/402#issuecomment-5735108352). Each case supplies finite four-byte big-endian words and checks the result and exact input consumption. The bounded conversion cases use positive bounds.

Only the dedicated child process substitutes `rand.Reader`. Run the cases sequentially and restore the reader after each case. The parent invokes the same executable with an anchored test selector, prevents child recursion, bounds both test and process lifetimes and captures diagnostics. Require successful exit and a completion marker emitted only after all 14 cases pass. Exhaustion, timeout, assertion failure or missing completion fails the test. Keep the parent entropy source and production code unchanged.

## Examples

The corpus covers byte order, high-bit clearing, power-of-two masking, modulo conversion and rejection boundaries. A run of 1,000 zeros illustrates a valid extreme sample. These examples establish conversion behavior for the supplied inputs and make no distribution claim.
