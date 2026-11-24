import TwistFiniteReadoutEvent60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistDerivedEvent60
open TwistReadoutScan60 TwistFiniteReadoutEvent60

variable {Ω G Key Tag : Type} [Fintype Ω] [DecidableEq Ω]
  [AddCommGroup G] [DecidableEq Key] [DecidableEq Tag]

def derivedTag (coordinate : Nat → G → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag) :
    Ω → Nat → G → Tag :=
  fun sample order point =>
    mac sample order (derive sample order (coordinate order point))

def observed (base : Nat → G) (coordinate : Nat → G → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) : Ω → Nat → Tag :=
  fun sample order =>
    derivedTag coordinate derive mac sample order (secret • base order)

def parityBad (derive : Ω → Nat → Nat → Key)
    (mac : Ω → Nat → Key → Tag) : Finset Ω :=
  Finset.univ.filter fun sample =>
    mac sample 1 (derive sample 1 0) =
      mac sample 1 (derive sample 1 1)

/-- A derived-tag match is contained in the union of the KDF-collision and
    post-KDF tag-collision events. No independence is assumed. -/
theorem derived_pair_bound
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (order left right : Nat)
    (kdfLaw :
      (Finset.univ.filter (fun sample =>
        derive sample order left = derive sample order right)).card * 2 ^ 256 ≤
          Fintype.card Ω)
    (tagLaw :
      (Finset.univ.filter (fun sample =>
        derive sample order left ≠ derive sample order right ∧
        mac sample order (derive sample order left) =
          mac sample order (derive sample order right))).card * 2 ^ 256 ≤
          Fintype.card Ω) :
    (Finset.univ.filter (fun sample =>
      mac sample order (derive sample order left) =
        mac sample order (derive sample order right))).card * 2 ^ 256 ≤
          2 * Fintype.card Ω := by
  have covered :
      (Finset.univ.filter (fun sample =>
        mac sample order (derive sample order left) =
          mac sample order (derive sample order right))) ⊆
        (Finset.univ.filter (fun sample =>
          derive sample order left = derive sample order right)) ∪
        (Finset.univ.filter (fun sample =>
          derive sample order left ≠ derive sample order right ∧
          mac sample order (derive sample order left) =
            mac sample order (derive sample order right))) := by
    intro sample member
    have matched := (Finset.mem_filter.mp member).2
    by_cases same : derive sample order left = derive sample order right
    · exact Finset.mem_union_left _ (by simp [same])
    · exact Finset.mem_union_right _ (by simp [same, matched])
  have cardinal := Finset.card_le_card covered
  have unionCard := Finset.card_union_le
    (Finset.univ.filter (fun sample =>
      derive sample order left = derive sample order right))
    (Finset.univ.filter (fun sample =>
      derive sample order left ≠ derive sample order right ∧
      mac sample order (derive sample order left) =
        mac sample order (derive sample order right)))
  calc
    _ ≤ ((Finset.univ.filter (fun sample =>
        derive sample order left = derive sample order right)) ∪
        (Finset.univ.filter (fun sample =>
          derive sample order left ≠ derive sample order right ∧
          mac sample order (derive sample order left) =
            mac sample order (derive sample order right)))).card * 2 ^ 256 :=
      Nat.mul_le_mul_right _ cardinal
    _ ≤ ((Finset.univ.filter (fun sample =>
        derive sample order left = derive sample order right)).card +
        (Finset.univ.filter (fun sample =>
          derive sample order left ≠ derive sample order right ∧
          mac sample order (derive sample order left) =
            mac sample order (derive sample order right))).card) * 2 ^ 256 :=
      Nat.mul_le_mul_right _ unionCard
    _ = (Finset.univ.filter (fun sample =>
        derive sample order left = derive sample order right)).card * 2 ^ 256 +
        (Finset.univ.filter (fun sample =>
          derive sample order left ≠ derive sample order right ∧
          mac sample order (derive sample order left) =
            mac sample order (derive sample order right))).card * 2 ^ 256 := by
      rw [Nat.add_mul]
    _ ≤ Fintype.card Ω + Fintype.card Ω :=
      Nat.add_le_add kdfLaw tagLaw
    _ = 2 * Fintype.card Ω := by omega

/-- The 256-bit source laws are applied only to distinct canonical input
    coordinates. The geometric premise identifies those coordinates for all
    incorrect half-range guesses; a separate pair handles parity. -/
theorem derived_seven_factor_readout_128
    (base : Nat → G) (coordinate : Nat → G → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret field : Nat)
    (fieldLarge : 1 < field)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order)
    (coordinateNeg : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, coordinate order (-point) = coordinate order point)
    (coordinateBound : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, coordinate order point < field)
    (coordinateDistinct : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          coordinate order (guess • base order) ≠
            coordinate order (secret • base order))
    (kdfLaw : ∀ order, ∀ left < field, ∀ right < field,
      left ≠ right →
      (Finset.univ.filter (fun sample =>
        derive sample order left = derive sample order right)).card * 2 ^ 256 ≤
          Fintype.card Ω)
    (tagLaw : ∀ order, ∀ left < field, ∀ right < field,
      left ≠ right →
      (Finset.univ.filter (fun sample =>
        derive sample order left ≠ derive sample order right ∧
        mac sample order (derive sample order left) =
          mac sample order (derive sample order right))).card * 2 ^ 256 ≤
          Fintype.card Ω) :
    ((scanBad base (derivedTag coordinate derive mac)
      (observed base coordinate derive mac secret) secret) ∪
      parityBad derive mac).card * 2 ^ 128 ≤ Fintype.card Ω ∧
      ∀ sample ∉ (scanBad base (derivedTag coordinate derive mac)
          (observed base coordinate derive mac secret) secret) ∪
          parityBad derive mac,
        (collect (guessTag base (derivedTag coordinate derive mac) sample)
          (observed base coordinate derive mac secret sample)
          TwistSignedCRT.factors).1 =
            some (unsignedRecords secret TwistSignedCRT.factors) ∧
        secret % 37220200115549684379403037 ∈
          SignedCrtRepresentatives.rawRepresentatives
            (unsignedRecords secret TwistSignedCRT.factors) ∧
        (SignedCrtRepresentatives.rawRepresentatives
          (unsignedRecords secret TwistSignedCRT.factors)).length ≤ 128 ∧
        (collect (guessTag base (derivedTag coordinate derive mac) sample)
          (observed base coordinate derive mac secret sample)
          TwistSignedCRT.factors).2 ≤ 1417913 := by
  have pairLaw : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
        (collision base (derivedTag coordinate derive mac)
          (observed base coordinate derive mac secret) order guess).card *
            2 ^ 256 ≤ 2 * Fintype.card Ω := by
    intro order member guess within wrong
    have different := coordinateDistinct order member guess within wrong
    have leftBound := coordinateBound order member (guess • base order)
    have rightBound := coordinateBound order member (secret • base order)
    have eventEq :
        collision base (derivedTag coordinate derive mac)
          (observed base coordinate derive mac secret) order guess =
        Finset.univ.filter (fun sample =>
          mac sample order (derive sample order
            (coordinate order (guess • base order))) =
          mac sample order (derive sample order
            (coordinate order (secret • base order)))) := by
      ext sample
      change sample ∈ Finset.univ.filter (fun value =>
          mac value order (derive value order
            (coordinate order (guess • base order))) =
          mac value order (derive value order
            (coordinate order (secret • base order)))) ↔ _
      constructor
      · intro member
        exact Finset.mem_filter.mpr
          ⟨Finset.mem_univ _, (Finset.mem_filter.mp member).2⟩
      · intro member
        exact Finset.mem_filter.mpr
          ⟨Finset.mem_univ _, (Finset.mem_filter.mp member).2⟩
    rw [eventEq]
    exact derived_pair_bound derive mac order
      (coordinate order (guess • base order))
      (coordinate order (secret • base order))
      (kdfLaw order _ leftBound _ rightBound different)
      (tagLaw order _ leftBound _ rightBound different)
  have parityBound : (parityBad derive mac).card * 2 ^ 256 ≤
      2 * Fintype.card Ω := by
    simpa only [parityBad] using
      (derived_pair_bound derive mac 1 0 1
        (kdfLaw 1 0 (by omega) 1 fieldLarge (by decide))
        (tagLaw 1 0 (by omega) 1 fieldLarge (by decide)))
  exact seven_factor_joint_readout_128 base
    (derivedTag coordinate derive mac)
    (observed base coordinate derive mac secret) secret (parityBad derive mac)
    exactOrder
    (by intro sample order member point; simp [derivedTag, coordinateNeg order member point])
    (by intro sample order member; rfl)
    pairLaw parityBound

end Cryptopals.TwistDerivedEvent60
