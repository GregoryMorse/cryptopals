import SEAEtaJExtraction
import SEAEtaNewtonIntegralSpecialization

import Mathlib.Tactic

set_option autoImplicit false

/-! The manual low-first convolution and descending j-coefficient
extraction commute with coefficient reduction from integers to ZMod.
Together with exact Newton division, this supplies the arithmetic part
of the integer/finite-field eta-generator parity bridge. -/
namespace Cryptopals.SEAEtaExtractionSpecialization

open SEAEtaPhase
open SEAEtaPowerStreams
open SEAEtaJTriangular
open SEAEtaJExtraction

theorem convolution_cast (p : ℕ) (left right : ℕ → ℤ) (n : ℕ) :
    ((convolutionCoefficient left right n : ℤ) : ZMod p) =
      convolutionCoefficient
        (fun k => (left k : ZMod p))
        (fun k => (right k : ZMod p)) n := by
  simp [convolutionCoefficient, Int.cast_sum]

theorem power_stream_cast (p : ℕ) (base : ℕ → ℤ) (i n : ℕ) :
    ((powerStream base i n : ℤ) : ZMod p) =
      powerStream (fun k => (base k : ZMod p)) i n := by
  induction i generalizing n with
  | zero => simp [powerStream, oneStream]
  | succ i ih =>
      change ((convolutionCoefficient (powerStream base i) base n : ℤ) :
        ZMod p) =
        convolutionCoefficient
          (powerStream (fun k => (base k : ZMod p)) i)
          (fun k => (base k : ZMod p)) n
      rw [convolution_cast]
      apply Finset.sum_congr rfl
      intro k _
      simpa only using congrArg
        (fun x : ZMod p => x * (base (n - k) : ZMod p)) (ih k)

theorem finite_prefix_cast (p : ℕ) (base : ℕ → ℤ)
    (precision n : ℕ) :
    ((finitePrefix base precision n : ℤ) : ZMod p) =
      finitePrefix (fun k => (base k : ZMod p)) precision n := by
  by_cases h : n < precision <;> simp [finitePrefix, h]

theorem finite_power_stream_cast (p : ℕ) (base : ℕ → ℤ)
    (precision i n : ℕ) :
    ((finitePowerStream base precision i n : ℤ) : ZMod p) =
      finitePowerStream (fun k => (base k : ZMod p)) precision i n := by
  simp only [finite_power_stream_exact]
  by_cases h : n < precision
  · simp [finitePrefix, h, power_stream_cast]
  · simp [finitePrefix, h]

theorem inverse_unit_cast (p : ℕ) (unit : ℕ → ℤ) (n : ℕ) :
    ((inverseUnitCoefficient unit n : ℤ) : ZMod p) =
      inverseUnitCoefficient (fun k => (unit k : ZMod p)) n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
      cases n with
      | zero => simp [inverseUnitCoefficient]
      | succ m =>
          rw [inverseUnitCoefficient, inverseUnitCoefficient]
          simp only [Int.cast_neg, Int.cast_sum, Int.cast_mul]
          congr 1
          apply Finset.sum_congr rfl
          intro j _
          rw [ih j j.isLt]

theorem normalized_cell_cast (p : ℕ)
    (unit coefficients : ℕ → ℤ) (weight n : ℕ) :
    ((normalizedPolynomialCell unit coefficients weight n : ℤ) : ZMod p) =
      normalizedPolynomialCell
        (fun k => (unit k : ZMod p))
        (fun k => (coefficients k : ZMod p)) weight n := by
  simp only [normalizedPolynomialCell, Int.cast_sum, Int.cast_mul]
  apply Finset.sum_congr rfl
  intro k _
  rw [power_stream_cast]

theorem extracted_prefix_cast (p : ℕ)
    (unit target : ℕ → ℤ) (weight steps n : ℕ) :
    ((extractedPrefix unit target weight steps n : ℤ) : ZMod p) =
      extractedPrefix
        (fun k => (unit k : ZMod p))
        (fun k => (target k : ZMod p)) weight steps n := by
  induction steps generalizing n with
  | zero => simp [extractedPrefix]
  | succ steps ih =>
      by_cases h : n = steps
      · subst n
        simp only [extractedPrefix, Function.update_self, Int.cast_sub]
        rw [normalized_cell_cast]
        apply congrArg (fun c : ℕ → ZMod p =>
          (target steps : ZMod p) -
            normalizedPolynomialCell
              (fun k => (unit k : ZMod p)) c weight steps)
        funext k
        exact ih k
      · simp only [extractedPrefix, Function.update_of_ne h]
        exact ih n

end Cryptopals.SEAEtaExtractionSpecialization
