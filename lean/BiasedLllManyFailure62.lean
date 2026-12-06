import BiasedLllFiniteFailure62
import FiniteRetryMany62

set_option autoImplicit false
set_option Elab.async false

/-! Conditional whole failure law for 128 independent LLL datasets.
It replaces the earlier two-run premise `bad fraction ≤ 1/q` with the
weaker premise `bad fraction ≤ 1/2`. The actual finite source law and
the latter exposure count remain to be established. -/
namespace Cryptopals.BiasedLllManyFailure62

open Cryptopals.BiasedLllFiniteFailure62

theorem one_hundred_twenty_eight_run_bound {n : Nat} {Ω : Type*}
    [Fintype Ω] [DecidableEq Ω] [Nonempty Ω]
    (scale q d : Int) (t u bias : Ω → Fin n → Int)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (lower : 0 ≤ d) (upper : d < q)
    (publicCheck : Int → Bool) (accepted : publicCheck d = true)
    (unique : ∀ candidate, publicCheck candidate = true → candidate = d)
    (halfBad : 2 *
      (badSamples scale q d t u bias nonzeroScale
        (ne_of_gt positiveModulus)).card ≤ Fintype.card Ω) :
    ((FiniteRetryMany62.failed
      (runSample scale q t u nonzeroScale (ne_of_gt positiveModulus)
        publicCheck) d 128).card : Rat) /
        (Fintype.card (Fin 128 → Ω) : Rat) ≤
      (1 : Rat) / 2 ^ 128 := by
  exact FiniteRetryMany62.failure_probability_128
    (runSample scale q t u nonzeroScale (ne_of_gt positiveModulus)
      publicCheck)
    d (badSamples scale q d t u bias nonzeroScale
      (ne_of_gt positiveModulus))
    (fun sample candidate found => run_sound scale q d t u nonzeroScale
      (ne_of_gt positiveModulus) publicCheck unique sample candidate found)
    (fun sample outside => run_complete_outside_bad scale q d t u bias
      nonzeroScale positiveModulus lower upper publicCheck accepted unique
      sample outside)
    halfBad

end Cryptopals.BiasedLllManyFailure62
