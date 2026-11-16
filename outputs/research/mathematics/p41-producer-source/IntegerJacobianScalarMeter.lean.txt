import IntegerJacobianScalar

set_option autoImplicit false

/-! A value-preserving meter for the actual manual binary loop. The two
prices are the complete doubleCoordinates and addFixed kernels, including
the equal-point doubling branch inside addFixed. They are not CPU cycles. -/
namespace Cryptopals.IntegerJacobianScalarMeter

open IntegerJacobianArithmetic

structure Result where
  point : Point
  doubles : Nat
  additions : Nat

def run (p : Nat) (a : Int) (base : Option (Nat × Nat)) : Nat → Nat → Point → Result
  | 0, _, point => ⟨point, 0, 0⟩
  | count + 1, scalar, point =>
      let previous := run p a base count (scalar / 2) point
      let doubled := doubleCoordinates p a 1 true previous.point
      if scalar % 2 = 0 then ⟨doubled, previous.doubles + 1, previous.additions⟩ else
        ⟨addFixed p a 1 true doubled base, previous.doubles + 1, previous.additions + 1⟩

theorem point_exact (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (count scalar : Nat) (point : Point) :
    (run p a base count scalar point).point = IntegerJacobianScalar.run p a base count scalar point := by
  induction count generalizing scalar with
  | zero => rfl
  | succ count ih =>
      simp only [run, IntegerJacobianScalar.run, IntegerJacobianScalar.step]
      split <;> simp only [ih]

theorem doubles_exact (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (count scalar : Nat) (point : Point) : (run p a base count scalar point).doubles = count := by
  induction count generalizing scalar with
  | zero => rfl
  | succ count ih => simp only [run]; split <;> simp only [ih]

theorem additions_bound (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (count scalar : Nat) (point : Point) : (run p a base count scalar point).additions ≤ count := by
  induction count generalizing scalar with
  | zero => exact le_rfl
  | succ count ih =>
      simp only [run]
      split
      · exact (ih (scalar / 2)).trans (Nat.le_succ count)
      · exact Nat.succ_le_succ (ih (scalar / 2))

theorem complete_kernel_call_bound (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (count scalar : Nat) (point : Point) :
    (run p a base count scalar point).doubles + (run p a base count scalar point).additions ≤ 2 * count := by
  rw [doubles_exact]
  have bound := additions_bound p a base count scalar point
  omega

def work (doublePrice addPrice : Nat) (result : Result) : Nat :=
  result.doubles * doublePrice + result.additions * addPrice

theorem weighted_work_bound (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (count scalar : Nat) (point : Point) (doublePrice addPrice : Nat) :
    work doublePrice addPrice (run p a base count scalar point) ≤ count * (doublePrice + addPrice) := by
  unfold work
  rw [doubles_exact, Nat.mul_add]
  exact Nat.add_le_add_left (Nat.mul_le_mul_right addPrice (additions_bound p a base count scalar point)) _

theorem fixed_256_work (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (scalar : Nat) (point : Point) (doublePrice addPrice : Nat) :
    work doublePrice addPrice (run p a base 256 scalar point) ≤ 256 * (doublePrice + addPrice) :=
  weighted_work_bound p a base 256 scalar point doublePrice addPrice

theorem fixed_256_kernel_calls (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (scalar : Nat) (point : Point) :
    (run p a base 256 scalar point).doubles + (run p a base 256 scalar point).additions ≤ 512 :=
  complete_kernel_call_bound p a base 256 scalar point

end Cryptopals.IntegerJacobianScalarMeter
