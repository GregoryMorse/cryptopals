import FiniteFunctionCollision60
import TwistDerivedEvent60
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistUniformFunctionModel60

open FiniteFunctionCollision60

abbrev UniformSample (field : Nat) : Type :=
  TwoStageSample (Fin (field + 1)) (Fin 1)

def embed (field value : Nat) : Fin (field + 1) :=
  if h : value < field + 1 then ⟨value, h⟩ else 0

theorem embed_injective_below (field left right : Nat)
    (leftBound : left < field) (rightBound : right < field)
    (different : left ≠ right) : embed field left ≠ embed field right := by
  intro equal
  have hl : left < field + 1 := by omega
  have hr : right < field + 1 := by omega
  have values := congrArg Fin.val equal
  simp only [embed, hl, hr, ↓reduceDIte] at values
  exact different values

def uniformDerive (field : Nat) :
    UniformSample field → Nat → Nat → Fin (2 ^ 256) :=
  fun sample _order value => sample.1 (embed field value)

def uniformTag (field : Nat) :
    UniformSample field → Nat → Fin (2 ^ 256) → Fin (2 ^ 256) :=
  fun sample _order key => sample.2 (0, key)

theorem kdf_pair_count_256 (field order left right : Nat)
    (leftBound : left < field) (rightBound : right < field)
    (different : left ≠ right) :
    (Finset.univ.filter (fun sample : UniformSample field =>
      uniformDerive field sample order left =
        uniformDerive field sample order right)).card * 2 ^ 256 ≤
          Fintype.card (UniformSample field) := by
  change (Finset.univ.filter (fun sample :
      TwoStageSample (Fin (field + 1)) (Fin 1) =>
      sample.1 (embed field left) = sample.1 (embed field right))).card *
        2 ^ 256 ≤ Fintype.card (TwoStageSample (Fin (field + 1)) (Fin 1))
  exact two_stage_first_collision_256 (Order := Fin 1)
    (embed field left) (embed field right)
    (embed_injective_below field left right leftBound rightBound different)

theorem tag_pair_count_256 (field order left right : Nat)
    : (Finset.univ.filter (fun sample : UniformSample field =>
      uniformDerive field sample order left ≠
        uniformDerive field sample order right ∧
      uniformTag field sample order (uniformDerive field sample order left) =
        uniformTag field sample order (uniformDerive field sample order right))).card *
          2 ^ 256 ≤ Fintype.card (UniformSample field) := by
  change (Finset.univ.filter (fun sample :
      TwoStageSample (Fin (field + 1)) (Fin 1) =>
      sample.1 (embed field left) ≠ sample.1 (embed field right) ∧
        sample.2 (0, sample.1 (embed field left)) =
          sample.2 (0, sample.1 (embed field right)))).card *
            2 ^ 256 ≤ Fintype.card (TwoStageSample (Fin (field + 1)) (Fin 1))
  exact two_stage_second_collision_256 (Coordinate := Fin (field + 1))
    (0 : Fin 1) (embed field left) (embed field right)

/-- The existing seven-factor scan and signed readout are complete outside a
128-bit bad event in this finite product-function model. -/
theorem model_seven_factor_readout_128 {G : Type} [AddCommGroup G]
    (base : Nat → G) (coordinate : Nat → G → Nat)
    (secret field : Nat) (fieldLarge : 1 < field)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order)
    (coordinateNeg : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, coordinate order (-point) = coordinate order point)
    (coordinateBound : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, coordinate order point < field)
    (coordinateDistinct : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < TwistReadoutScan60.halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          coordinate order (guess • base order) ≠
            coordinate order (secret • base order)) :
    ((TwistFiniteReadoutEvent60.scanBad base
        (TwistDerivedEvent60.derivedTag coordinate
          (uniformDerive field) (uniformTag field))
        (TwistDerivedEvent60.observed base coordinate
          (uniformDerive field) (uniformTag field) secret) secret) ∪
      TwistDerivedEvent60.parityBad
        (uniformDerive field) (uniformTag field)).card * 2 ^ 128 ≤
          Fintype.card (UniformSample field) ∧
      ∀ sample ∉
        (TwistFiniteReadoutEvent60.scanBad base
          (TwistDerivedEvent60.derivedTag coordinate
            (uniformDerive field) (uniformTag field))
          (TwistDerivedEvent60.observed base coordinate
            (uniformDerive field) (uniformTag field) secret) secret) ∪
          TwistDerivedEvent60.parityBad
            (uniformDerive field) (uniformTag field),
        (TwistReadoutScan60.collect
          (TwistFiniteReadoutEvent60.guessTag base
            (TwistDerivedEvent60.derivedTag coordinate
              (uniformDerive field) (uniformTag field)) sample)
          (TwistDerivedEvent60.observed base coordinate
            (uniformDerive field) (uniformTag field) secret sample)
          TwistSignedCRT.factors).1 =
            some (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
        secret % 37220200115549684379403037 ∈
          SignedCrtRepresentatives.rawRepresentatives
            (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
        (SignedCrtRepresentatives.rawRepresentatives
          (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors)).length ≤
            128 ∧
        (TwistReadoutScan60.collect
          (TwistFiniteReadoutEvent60.guessTag base
            (TwistDerivedEvent60.derivedTag coordinate
              (uniformDerive field) (uniformTag field)) sample)
          (TwistDerivedEvent60.observed base coordinate
            (uniformDerive field) (uniformTag field) secret sample)
          TwistSignedCRT.factors).2 ≤ 1417913 := by
  classical
  have result := TwistDerivedEvent60.derived_seven_factor_readout_128
    (Ω := UniformSample field) (G := G)
    (Key := Fin (2 ^ 256)) (Tag := Fin (2 ^ 256))
    base coordinate (uniformDerive field) (uniformTag field)
    secret field fieldLarge exactOrder coordinateNeg coordinateBound coordinateDistinct
    (by
      intro order left leftBound right rightBound different
      exact kdf_pair_count_256 field order left right
        leftBound rightBound different)
    (by
      intro order left leftBound right rightBound different
      exact tag_pair_count_256 field order left right)
  exact result

end Cryptopals.TwistUniformFunctionModel60
