import SEATonelliNonresidueWork
import SEATonelliOuterWork
import SEAManualSquareRoot59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The complete bounded manual square-root route, from original signed
input to rejection, exhaustion or verified canonical root. Its static
budget includes all branches; no successful search transcript is a premise. -/
namespace Cryptopals.SEAModularRootEntryWork

open SchoofCrtStepWork SEAModularRootPowerWork SEATonelliParameters59

structure Report where
  value : Except Unit (Option Nat)
  work : Nat

/-- Header, branch and shortcut-exponent controls. Untaken rows may be
paid too. Signed normalization itself has its separate exact host price. -/
def headerControls (p limit : Nat) [Fact (Nat.Prime p)] (value : ZMod p) : Nat :=
  charge p 2+charge limit 0+charge p 2+charge (value.val : Int) 0+
    charge p 4+charge (p%4 : Nat) 3+charge p 1+
    charge (p+1 : Nat) 4+charge ((p+1)/4 : Nat) 0+12

def headerUnit (p : Nat) : Nat := (2*(p.size+1)+1)^2
def headerBudget (p : Nat) : Nat := 9*headerUnit p+12

theorem header_controls_cost (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (value : ZMod p)
    (bounded : limit ≤ p.size) : headerControls p limit value ≤ headerBudget p := by
  have large := modulus_bits p
  have hp : (p : Int).natAbs.size ≤ p.size+1 := by simp
  have hl : (limit : Int).natAbs.size ≤ p.size+1 := by
    simpa only [Int.natAbs_natCast] using (SEATonelliHalvingWork.size_le_value limit).trans (by omega)
  have hv : (value.val : Int).natAbs.size ≤ p.size+1 := by
    simpa only [Int.natAbs_natCast] using (field_bits p value).trans (by omega : p.size ≤ p.size+1)
  have h0 : (0 : Int).natAbs.size ≤ p.size+1 := by simp
  have h1 : (1 : Int).natAbs.size ≤ p.size+1 := by change 1 ≤ p.size+1; omega
  have h2 : (2 : Int).natAbs.size ≤ p.size+1 := by change 2 ≤ p.size+1; omega
  have h3 : (3 : Int).natAbs.size ≤ p.size+1 := by change 2 ≤ p.size+1; omega
  have h4 : (4 : Int).natAbs.size ≤ p.size+1 := by change 3 ≤ p.size+1; omega
  have hr : ((p%4 : Nat) : Int).natAbs.size ≤ p.size+1 := by
    simpa only [Int.natAbs_natCast] using
      (Nat.size_le_size (by omega : p%4 ≤ 3)).trans (by change 2 ≤ p.size+1; omega)
  have plus : (p+1).size ≤ p.size+1 := by
    have upper := Nat.lt_size_self p
    apply Nat.size_le.mpr
    rw [pow_succ]
    have positive : 0 < 2^p.size := by positivity
    omega
  have hplus : ((p+1 : Nat) : Int).natAbs.size ≤ p.size+1 := by simpa only [Int.natAbs_natCast] using plus
  have hquarter : (((p+1)/4 : Nat) : Int).natAbs.size ≤ p.size+1 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size (Nat.div_le_self (p+1) 4)).trans plus
  have a := charge_bound p 2 (p.size+1) hp h2
  have b := charge_bound limit 0 (p.size+1) hl h0
  have c := charge_bound value.val 0 (p.size+1) hv h0
  have d := charge_bound p 4 (p.size+1) hp h4
  have e := charge_bound (p%4 : Nat) 3 (p.size+1) hr h3
  have f := charge_bound p 1 (p.size+1) hp h1
  have g := charge_bound (p+1 : Nat) 4 (p.size+1) hplus h4
  have h := charge_bound ((p+1)/4 : Nat) 0 (p.size+1) hquarter h0
  unfold headerControls headerBudget headerUnit
  omega

def finishCost (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p) : Nat :=
  (SEAFieldPowerWork.multiply p root.val root.val ()).cost+
    charge ((root^2).val : Int) value.val+charge p root.val+
    charge root.val (p-root.val : Nat)+6

def finishBudget (p : Nat) : Nat := SEAFieldPowerWork.unitBudget p+3*controlUnit p+6

def finish (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p) : Report :=
  ⟨if root^2=value then .ok (some (SEATonelliSource59.canonicalRoot p root)) else .error (),
    finishCost p value root⟩

theorem finish_cost (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p) :
    (finish p value root).work ≤ finishBudget p := by
  have hc : 0 ≤ (root.val : Int) ∧ (root.val : Int) < p :=
    ⟨by omega,by exact_mod_cast ZMod.val_lt root⟩
  have product := SEAFieldPowerWork.multiply_cost p root.val root.val () hc hc
  have hr : (root.val : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using field_bits p root
  have hv : (value.val : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using field_bits p value
  have hs : ((root^2).val : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using field_bits p (root^2)
  have hp : (p : Int).natAbs.size ≤ p.size := by simp
  have hd : ((p-root.val : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size (Nat.sub_le p root.val)
  have a := charge_bound (root^2).val value.val p.size hs hv
  have b := charge_bound p root.val p.size hp hr
  have c := charge_bound root.val (p-root.val : Nat) p.size hr hd
  change finishCost p value root ≤ _
  unfold finishCost finishBudget controlUnit
  omega

theorem finish_value (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p) (square : root^2=value) :
    (finish p value root).value=.ok (some (SEATonelliSource59.canonicalRoot p root)) := by
  simp only [finish,ite_eq_left square]

def initialCost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) (candidate odd : Nat) : Nat :=
  charge p 1+charge odd 1+charge (odd+1 : Nat) 2+4+
    (power csharp p value ((odd+1)/2)).cost+
    (power csharp p value odd).cost+(power csharp p (candidate : ZMod p) odd).cost

def initialBudget (p : Nat) : Nat := 3*controlUnit p+4+3*powerBudget p

theorem initial_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p)
    (candidate odd : Nat) (bounded : odd < p) :
    initialCost csharp p value candidate odd ≤ initialBudget p := by
  have oddBits := Nat.size_le_size bounded.le
  have plusBits := Nat.size_le_size (by omega : odd+1 ≤ p)
  have halfBits := (Nat.size_le_size (Nat.div_le_self (odd+1) 2)).trans plusBits
  have a := power_cost csharp p value ((odd+1)/2) halfBits
  have b := power_cost csharp p value odd oddBits
  have c := power_cost csharp p (candidate : ZMod p) odd oddBits
  have hp : (p : Int).natAbs.size ≤ p.size := by simp
  have ho : (odd : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using oddBits
  have hplus : ((odd+1 : Nat) : Int).natAbs.size ≤ p.size := by simpa only [Int.natAbs_natCast] using plusBits
  have h1 : (1 : Int).natAbs.size ≤ p.size := by change 1 ≤ p.size; have := modulus_bits p; omega
  have h2 : (2 : Int).natAbs.size ≤ p.size := by change 2 ≤ p.size; exact modulus_bits p
  have d := charge_bound p 1 p.size hp h1
  have e := charge_bound odd 1 p.size ho h1
  have f := charge_bound (odd+1 : Nat) 2 p.size hplus h2
  unfold initialCost initialBudget controlUnit
  omega

def slow (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (value : ZMod p) : Report :=
  let split := splitTwos (p-1)
  let splitWork := SEATonelliHalvingWork.cost (p-1) 0
  let scanned := SEATonelliNonresidueWork.scan csharp p limit limit 2 0
  match scanned.value with
  | none => ⟨.error (),splitWork+scanned.work⟩
  | some candidate =>
      let prepared := initialCost csharp p value candidate split.1
      let looped := SEATonelliOuterWork.loop csharp p
        (SEATonelliSource59.initial value (candidate : ZMod p) split.1 split.2)
      match looped.value with
      | none => ⟨.error (),splitWork+scanned.work+prepared+looped.work⟩
      | some result =>
          let done := finish p value result.1
          ⟨done.value,splitWork+scanned.work+prepared+looped.work+done.work⟩

def slowBudget (csharp : Bool) (p limit : Nat) : Nat :=
  (p.size+1)*SEATonelliHalvingWork.rowBudget p.size+
    SEATonelliNonresidueWork.budget csharp p limit+initialBudget p+
    (p.size+1)*SEATonelliOuterWork.roundBudget p+finishBudget p

theorem slow_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (value : ZMod p)
    (bounded : limit ≤ p.size) : (slow csharp p limit value).work ≤ slowBudget csharp p limit := by
  have split := SEATonelliHalvingWork.initialization_cost (p-1) p.size (modulus_bits p)
    (Nat.size_le_size (Nat.sub_le p 1))
  have scan := SEATonelliNonresidueWork.initial_scan_cost csharp p limit bounded
  have oddBound : (splitTwos (p-1)).1 < p := by
    have := SEATonelliHalvingWork.split_odd_bounded (p-1)
    have := (Fact.out : Nat.Prime p).pos
    omega
  have expBound : (splitTwos (p-1)).2 ≤ p.size :=
    (SEATonelliHalvingWork.split_exponent_bounded (p-1)).trans (Nat.size_le_size (Nat.sub_le p 1))
  unfold slow
  dsimp only
  split
  · dsimp only; unfold slowBudget; omega
  next candidate found =>
    have prepare := initial_cost csharp p value candidate _ oddBound
    have loop := SEATonelliOuterWork.initial_loop_cost csharp p
      (SEATonelliSource59.initial value (candidate : ZMod p) (splitTwos (p-1)).1 (splitTwos (p-1)).2) expBound
    split
    · dsimp only; unfold slowBudget; omega
    next result returned =>
      dsimp only
      have finalWork := finish_cost p value result.1
      unfold slowBudget
      omega

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (input : Int) : Report :=
  let value : ZMod p := input
  let header := SEAFieldScalarWork.normalizeCost csharp p input+headerControls p limit value
  if p=2 then ⟨.ok (some value.val),header⟩
  else if value=0 then ⟨.ok (some 0),header⟩
  else
    let tested := legendreCost csharp p value
    if value^(eulerExponent p)≠1 then ⟨.ok none,header+tested⟩
    else if p%4=3 then
      let root := value^((p+1)/4)
      let done := finish p value root
      ⟨done.value,header+tested+(power csharp p value ((p+1)/4)).cost+done.work⟩
    else
      let done := slow csharp p limit value
      ⟨done.value,header+tested+done.work⟩

def budget (csharp : Bool) (p limit inputBits : Nat) : Nat :=
  SEAFieldScalarWork.normalizeBudget p inputBits+headerBudget p+legendreBudget p+
    powerBudget p+finishBudget p+slowBudget csharp p limit

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit inputBits : Nat)
    (input : Int) (limitBound : limit ≤ p.size) (inputBound : input.natAbs.size ≤ inputBits) :
    (compute csharp p limit input).work ≤ budget csharp p limit inputBits := by
  let value : ZMod p := input
  have normalization := SEAFieldScalarWork.normalize_complete_cost csharp p inputBits
    (Fact.out : Nat.Prime p).pos input inputBound
  have header := header_controls_cost p limit value limitBound
  have test := legendre_complete_cost csharp p value
  have shortcut := power_cost csharp p value ((p+1)/4)
    (Nat.size_le_size (by have := (Fact.out : Nat.Prime p).two_le; omega : (p+1)/4 ≤ p))
  have finalWork := finish_cost p value (value^((p+1)/4))
  have slowWork := slow_complete_cost csharp p limit value limitBound
  dsimp only [value] at header test shortcut finalWork slowWork
  unfold compute
  dsimp only
  split_ifs <;> dsimp only <;> unfold budget <;> omega

end Cryptopals.SEAModularRootEntryWork
