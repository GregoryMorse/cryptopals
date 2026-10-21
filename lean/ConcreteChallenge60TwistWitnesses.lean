import ConcreteChallenge60TwistScalar

/-! Published-host twist points witnessing subgroup orders used by Challenge 60. -/
namespace Cryptopals.ConcreteChallenge60TwistWitnesses

open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistCount

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

set_option maxRecDepth 100000
set_option maxHeartbeats 0
set_option linter.style.haveILetI false


def twistSeed6 : Twist.Point := by
  exact .some 368 45576386485169384145553191277701734808
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistSeed6_coordinate :
    groupU (178 : F) 2 twistSeed6 = some 6 := by
  decide +kernel

theorem twistSeed6_rejected_base :
    ¬ ∃ y : F, y ^ 2 = rhs 534 6 := by
  have nonzero : rhs (534 : F) 6 ≠ 0 := by decide
  have character : quadraticChar F (rhs (534 : F) 6) = -1 := by
    rw [quadraticChar_eq_pow_of_char_ne_two field_is_odd nonzero]
    have card : Fintype.card F = 233970423115425145524320034830162017933 :=
      ZMod.card _
    rw [card]
    decide +kernel
  have nonsquare := quadraticChar_neg_one_iff_not_isSquare.mp character
  intro ⟨y, equation⟩
  exact nonsquare ⟨y, by simpa [pow_two] using equation.symm⟩

/-- The host's first four tested integers pass its base-curve test. Thus the
    first twist candidate from start 2 is the certified seed 6. -/
theorem earlier_inputs_on_base :
    (∃ y : F, y ^ 2 = rhs 534 2) ∧
      (∃ y : F, y ^ 2 = rhs 534 3) ∧
      (∃ y : F, y ^ 2 = rhs 534 4) ∧
      (∃ y : F, y ^ 2 = rhs 534 5) := by
  refine ⟨⟨108014279961935920697758918465828980804, by decide +kernel⟩,
    ⟨21739813935231595752250109445154806560, by decide +kernel⟩,
    ⟨85518893674295321206118380980485522083, by decide +kernel⟩,
    ⟨63815774798368528298887426128354026124, by decide +kernel⟩⟩

def twistSeed1000 : Twist.Point := by
  exact .some 2356 92409808257312427984981700096836877848
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistSeed1000_coordinate :
    groupU (178 : F) 2 twistSeed1000 = some 1000 := by
  decide +kernel

theorem twistSeed1000_rejected_base :
    ¬ ∃ y : F, y ^ 2 = rhs 534 1000 := by
  have nonzero : rhs (534 : F) 1000 ≠ 0 := by decide
  have character : quadraticChar F (rhs (534 : F) 1000) = -1 := by
    rw [quadraticChar_eq_pow_of_char_ne_two field_is_odd nonzero]
    have card : Fintype.card F = 233970423115425145524320034830162017933 :=
      ZMod.card _
    rw [card]
    decide +kernel
  have nonsquare := quadraticChar_neg_one_iff_not_isSquare.mp character
  intro ⟨y, equation⟩
  exact nonsquare ⟨y, by simpa [pow_two] using equation.symm⟩

def twistPoint107 : Twist.Point := by
  exact .some 196337773143142968974886283316188029489
    73570526486604185150781897906290111334
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint107_exact_order : addOrderOf twistPoint107 = 107 := by
  have period : (107 : Nat) • twistPoint107 = 0 := by decide +kernel
  have nonzero : twistPoint107 ≠ 0 := by decide +kernel
  haveI : Fact (Nat.Prime 107) := ⟨by decide⟩
  exact addOrderOf_eq_prime period nonzero

theorem twistPoint107_coordinate :
    groupU (178 : F) 2 twistPoint107 =
      some 215154098129284057249603159073175023533 := by
  decide +kernel

def twistPoint11 : Twist.Point := by
  exact .some 113084242177693985813761104981518598141
    105799034885559721152607281804668359509
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint11_period : (11 : Nat) • twistPoint11 = 0 := by
  decide +kernel

theorem twistPoint11_nonzero : twistPoint11 ≠ 0 := by
  decide +kernel

theorem twistPoint11_exact_order : addOrderOf twistPoint11 = 11 := by
  haveI : Fact (Nat.Prime 11) := ⟨by decide⟩
  exact addOrderOf_eq_prime twistPoint11_period twistPoint11_nonzero

theorem twistPoint11_coordinate :
    groupU (178 : F) 2 twistPoint11 = some 173527332646559565669040569905840307859 := by
  decide +kernel


def twistPoint2323367 : Twist.Point := by
  exact .some 208802673604929513753502625071089987667
    32973370688903814839973401660406864402
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint2323367_period : (2323367 : Nat) • twistPoint2323367 = 0 := by
  decide +kernel

theorem twistPoint2323367_nonzero : twistPoint2323367 ≠ 0 := by
  decide +kernel

theorem twistPoint2323367_exact_order : addOrderOf twistPoint2323367 = 2323367 := by
  haveI : Fact (Nat.Prime 2323367) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint2323367_period twistPoint2323367_nonzero

theorem twistPoint2323367_coordinate :
    groupU (178 : F) 2 twistPoint2323367 = some 221386548360177329638911329950626002622 := by
  decide +kernel

def twistPoint197 : Twist.Point := by
  exact .some 104793048833195302818993729288063596354
    115720012064728131637043921412311064804
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint197_period : (197 : Nat) • twistPoint197 = 0 := by
  decide +kernel

theorem twistPoint197_nonzero : twistPoint197 ≠ 0 := by
  decide +kernel

theorem twistPoint197_exact_order : addOrderOf twistPoint197 = 197 := by
  haveI : Fact (Nat.Prime 197) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint197_period twistPoint197_nonzero

theorem twistPoint197_coordinate :
    groupU (178 : F) 2 twistPoint197 = some 52396524416597651409496864644031797999 := by
  decide +kernel

def twistPoint1621 : Twist.Point := by
  exact .some 27828968991771624409923513174850004567
    99781178212783473345168495858070430625
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint1621_period : (1621 : Nat) • twistPoint1621 = 0 := by
  decide +kernel

theorem twistPoint1621_nonzero : twistPoint1621 ≠ 0 := by
  decide +kernel

theorem twistPoint1621_exact_order : addOrderOf twistPoint1621 = 1621 := by
  haveI : Fact (Nat.Prime 1621) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint1621_period twistPoint1621_nonzero

theorem twistPoint1621_coordinate :
    groupU (178 : F) 2 twistPoint1621 = some 130899696053598384967121774002506011072 := by
  decide +kernel

def twistPoint105143 : Twist.Point := by
  exact .some 81699739481764221446145940687180006
    45035286191631470855303692324349457878
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint105143_period : (105143 : Nat) • twistPoint105143 = 0 := by
  decide +kernel

theorem twistPoint105143_nonzero : twistPoint105143 ≠ 0 := by
  decide +kernel

theorem twistPoint105143_exact_order : addOrderOf twistPoint105143 = 105143 := by
  haveI : Fact (Nat.Prime 105143) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint105143_period twistPoint105143_nonzero

theorem twistPoint105143_coordinate :
    groupU (178 : F) 2 twistPoint105143 = some 40849869740882110723072970343589825 := by
  decide +kernel

def twistPoint405373 : Twist.Point := by
  exact .some 126957302792059286023185027423842465045
    92223576662216761236200182551145334952
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twistPoint405373_period : (405373 : Nat) • twistPoint405373 = 0 := by
  decide +kernel

theorem twistPoint405373_nonzero : twistPoint405373 ≠ 0 := by
  decide +kernel

theorem twistPoint405373_exact_order : addOrderOf twistPoint405373 = 405373 := by
  haveI : Fact (Nat.Prime 405373) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint405373_period twistPoint405373_nonzero

theorem twistPoint405373_coordinate :
    groupU (178 : F) 2 twistPoint405373 = some 180463862953742215773752531127002241311 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistWitnesses
