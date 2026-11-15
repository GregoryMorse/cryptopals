import CrossOrderSignSeparation
import UnitCoordinateLadderParity
import CanonicalResidueCompletion
import PrattField

set_option autoImplicit false

/-! Complete candidate computation followed by the extra parity observation.
The secret is a correctness witness; all program inputs are observations,
public group/curve parameters, residue candidates and optional proposals. -/
namespace Cryptopals.CompleteSignParity

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates
open Cryptopals.CanonicalPointSigns

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]

noncomputable def finish (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (observedParity : Nat) :
    Option Nat × Nat :=
  let report := CanonicalResidueCompletion.complete p a b base limit modulus input residues proposals
  (report.1.bind (fun candidate => CrossOrderSignSeparation.select limit candidate observedParity), report.2)

theorem complete_recovery (large : 2 < p) (base : Point p a b)
    (limit modulus : Nat) (input : Int) (residues : List Nat)
    (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (odd : limit % 2 = 1) (exactOrder : addOrderOf base = limit)
    (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2*modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    (finish p a b base limit modulus input residues proposals (value % 2)).1 = some value := by
  obtain ⟨candidate,returned,candidateWithin,signClass⟩ :=
    CanonicalResidueCompletion.complete_scalar_class p a b large base limit modulus input
      residues proposals value exactOrder positive within canonical safeStride represented observed
  have signed : Cryptopals.MontgomeryTwist.sameSignClass limit value candidate := by
    rcases signClass with same | opposite
    · exact Or.inl same
    · exact Or.inr opposite.2
  have selected := CrossOrderSignSeparation.select_recovers limit value candidate odd within candidateWithin signed
  simp only [finish,returned,Option.bind_some,selected]

theorem complete_from_integer_observation (large : 2 < p) (base : Point p a b)
    (limit modulus : Nat) (input : Int) (residues : List Nat)
    (proposals : Point p a b → Nat → Option Nat) (value width : Nat) (coefficient : Int)
    (regular : (coefficient : ZMod p)+2 ≠ 0) (widthValid : value < 2^width)
    (odd : limit % 2 = 1) (exactOrder : addOrderOf base = limit)
    (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2*modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    (finish p a b base limit modulus input residues proposals
      (Cryptopals.ProjectiveIntegerLadder.ladder p coefficient 1 value width)).1 = some value := by
  rw [UnitCoordinateLadderParity.integer_ladder_parity p large coefficient regular value width widthValid]
  exact complete_recovery p a b large base limit modulus input residues proposals value
    odd exactOrder positive within canonical safeStride represented observed

theorem pair_attempt_count (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (observedParity : Nat) :
    (finish p a b base limit modulus input residues proposals observedParity).2 ≤ 2*residues.length :=
  CanonicalResidueCompletion.complete_count p a b base limit modulus input residues proposals

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem coordinate_none_iff (point : Point p a b) : coordinate p a b point = none ↔ point = 0 := by
  cases point with
  | zero => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | some x y proof => simp [coordinate]

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem encoded_coordinate_exists (point : Point p a b) :
    ∃ input : Option Int, input.map (normalize p) = coordinate p a b point := by
  cases point with
  | zero => exact ⟨none,rfl⟩
  | some x y proof =>
      refine ⟨some (x.val : Int), ?_⟩
      simp [coordinate,normalize_value]

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem published_integer_observation (value : Nat)
    (within : value < 29246302889428143187362802287225875743) :
    Cryptopals.ProjectiveIntegerLadder.ladder
      233970423115425145524320034830162017933 534 1 value 128 = value % 2 := by
  let : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
    ⟨PrattField.published_field_prime_literal⟩
  have width : 29246302889428143187362802287225875743 < 2^128 := by decide
  exact UnitCoordinateLadderParity.integer_ladder_parity
    233970423115425145524320034830162017933 (by decide) 534 (by decide)
    value 128 (within.trans width)

noncomputable def finishPublic (base : Point p a b) (limit modulus : Nat) (input : Option Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (observedParity : Nat) :
    Option Nat × Nat :=
  match input with
  | none => (if observedParity = 0 then some 0 else none, 0)
  | some finite => finish p a b base limit modulus finite residues proposals observedParity

theorem public_complete_recovery (large : 2 < p) (base : Point p a b)
    (limit modulus : Nat) (input : Option Int) (residues : List Nat)
    (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (odd : limit % 2 = 1) (exactOrder : addOrderOf base = limit)
    (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2*modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : input.map (normalize p) = coordinate p a b (value • base)) :
    (finishPublic p a b base limit modulus input residues proposals (value % 2)).1 = some value := by
  cases input with
  | none =>
      have groupZero : value • base = 0 :=
        (coordinate_none_iff p a b _).mp observed.symm
      have injective := nsmul_injOn_Iio_addOrderOf (x := base)
      have zero : value = 0 := injective
        (by change value < addOrderOf base; simpa only [exactOrder] using within)
        (by change (0 : Nat) < addOrderOf base; rw [exactOrder]; omega)
        (by simpa only [zero_nsmul] using groupZero)
      simp only [finishPublic,zero,Nat.zero_mod,ite_true]
  | some input =>
      exact complete_recovery p a b large base limit modulus input residues proposals value
        odd exactOrder positive within canonical safeStride represented observed.symm

theorem public_complete_from_integer_observation (large : 2 < p) (base : Point p a b)
    (limit modulus : Nat) (input : Option Int) (residues : List Nat)
    (proposals : Point p a b → Nat → Option Nat) (value width : Nat) (coefficient : Int)
    (regular : (coefficient : ZMod p)+2 ≠ 0) (widthValid : value < 2^width)
    (odd : limit % 2 = 1) (exactOrder : addOrderOf base = limit)
    (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2*modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : input.map (normalize p) = coordinate p a b (value • base)) :
    (finishPublic p a b base limit modulus input residues proposals
      (Cryptopals.ProjectiveIntegerLadder.ladder p coefficient 1 value width)).1 = some value := by
  rw [UnitCoordinateLadderParity.integer_ladder_parity p large coefficient regular value width widthValid]
  exact public_complete_recovery p a b large base limit modulus input residues proposals value
    odd exactOrder positive within canonical safeStride represented observed

theorem public_pair_attempt_count (base : Point p a b) (limit modulus : Nat) (input : Option Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (observedParity : Nat) :
    (finishPublic p a b base limit modulus input residues proposals observedParity).2 ≤ 2*residues.length := by
  cases input with
  | none => exact Nat.zero_le _
  | some input => exact pair_attempt_count p a b base limit modulus input residues proposals observedParity

theorem whole_failure_event_empty (large : 2 < p) (base : Point p a b) (limit modulus width : Nat)
    (inputs : Nat → Option Int) (residues : Nat → List Nat)
    (proposals : Nat → Point p a b → Nat → Option Nat) (coefficient : Int)
    (regular : (coefficient : ZMod p)+2 ≠ 0) (widthValid : limit ≤ 2^width)
    (odd : limit % 2 = 1) (exactOrder : addOrderOf base = limit) (positive : 0 < modulus)
    (canonical : ∀ value < limit, ∀ residue ∈ residues value, residue < modulus)
    (safeStride : 2*modulus ≤ limit) (represented : ∀ value < limit, value % modulus ∈ residues value)
    (observed : ∀ value < limit, (inputs value).map (normalize p) = coordinate p a b (value • base)) :
    {value | value < limit ∧
      (finishPublic p a b base limit modulus (inputs value) (residues value) (proposals value)
        (Cryptopals.ProjectiveIntegerLadder.ladder p coefficient 1 value width)).1 ≠ some value} = ∅ := by
  ext value
  constructor
  · intro bad
    have recovered := public_complete_from_integer_observation p a b large base limit modulus (inputs value)
      (residues value) (proposals value) value width coefficient regular
      (bad.1.trans_le widthValid) odd exactOrder positive bad.1 (canonical value bad.1)
      safeStride (represented value bad.1) (observed value bad.1)
    exact False.elim (bad.2 recovered)
  · intro impossible
    cases impossible

end Cryptopals.CompleteSignParity
