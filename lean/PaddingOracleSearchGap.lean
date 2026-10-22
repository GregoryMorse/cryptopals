import PaddingOracleHostRefine

/-!
A short certificate for a whole rejected search span. Each possible Euclidean
quotient is checked once; individual multipliers and RSA decryptions are not
replayed. The certificate is only a verifier: the attacker still calls its
private-key prefix oracle for every actual query.
-/

namespace Cryptopals.PaddingOracleSearchGap

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleHostRefine

def gapCheck (message modulus b first last : Int) : Bool :=
  if first > last then true else
    (intRange ((message * first) / modulus) ((message * last) / modulus)).all
      (fun quotient => decide
        (min last ((3 * b - 1 + quotient * modulus) / message) <
          max first (ceilDiv (2 * b + quotient * modulus) message)))

theorem gapCheck_sound (message modulus b first last : Int)
    (hMessage : 0 < message) (hModulus : 0 < modulus)
    (checked : gapCheck message modulus b first last = true) :
    ∀ multiplier, first ≤ multiplier → multiplier ≤ last →
      ¬ PrefixAccepted (message * multiplier) modulus b := by
  intro multiplier hFirst hLast hAccepted
  have hNotEmpty : ¬ first > last := by omega
  simp only [gapCheck, hNotEmpty, ite_false, List.all_eq_true] at checked
  let quotient := (message * multiplier) / modulus
  have hProductFirst := Int.mul_le_mul_of_nonneg_left hFirst (by omega : 0 ≤ message)
  have hProductLast := Int.mul_le_mul_of_nonneg_left hLast (by omega : 0 ≤ message)
  have hQuotientFirst := Int.ediv_le_ediv hModulus hProductFirst
  have hQuotientLast := Int.ediv_le_ediv hModulus hProductLast
  have hMember : quotient ∈ intRange ((message * first) / modulus) ((message * last) / modulus) :=
    (intRange_mem _ _ _).mpr ⟨hQuotientFirst, hQuotientLast⟩
  have hGap := of_decide_eq_true (checked quotient hMember)
  have hResidual := euclidean_quotient_witness message multiplier modulus b hAccepted
  have hLower : ceilDiv (2 * b + quotient * modulus) message ≤ multiplier := by
    rw [ceiling_division _ _ _ hMessage, Int.mul_comm multiplier message]
    dsimp [quotient]
    omega
  have hUpper : multiplier ≤ (3 * b - 1 + quotient * modulus) / message := by
    rw [Int.le_ediv_iff_mul_le hMessage, Int.mul_comm multiplier message]
    dsimp [quotient]
    omega
  simp only [Int.min_def, Int.max_def] at hGap
  split at hGap <;> split at hGap <;> omega

/-- A first-success loop returns exactly this hit and makes this many calls. -/
def FirstHit (accepts : Int → Prop) (first hit : Int) : Prop :=
  first ≤ hit ∧ accepts hit ∧ ∀ multiplier, first ≤ multiplier → multiplier < hit → ¬ accepts multiplier

theorem first_hit_certificate (message modulus b first hit : Int)
    (hMessage : 0 < message) (hModulus : 0 < modulus) (hOrder : first ≤ hit)
    (hRejected : gapCheck message modulus b first (hit - 1) = true)
    (hAccepted : PrefixAccepted (message * hit) modulus b) :
    FirstHit (fun multiplier => PrefixAccepted (message * multiplier) modulus b) first hit := by
  refine ⟨hOrder, hAccepted, ?_⟩
  intro multiplier hFirst hLast
  exact gapCheck_sound message modulus b first (hit - 1) hMessage hModulus hRejected
    multiplier hFirst (by omega)

theorem first_hit_unique (accepts : Int → Prop) (first left right : Int)
    (hLeft : FirstHit accepts first left) (hRight : FirstHit accepts first right) : left = right := by
  rcases hLeft with ⟨hLeftOrder, hLeftAccept, hLeftEarlier⟩
  rcases hRight with ⟨hRightOrder, hRightAccept, hRightEarlier⟩
  by_cases hLt : left < right
  · exact False.elim (hRightEarlier left hLeftOrder hLt hLeftAccept)
  · by_cases hGt : right < left
    · exact False.elim (hLeftEarlier right hRightOrder hGt hRightAccept)
    · omega

end Cryptopals.PaddingOracleSearchGap
