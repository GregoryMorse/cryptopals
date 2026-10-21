import Mathlib.Tactic

set_option autoImplicit false

/-! The exact, division-free first-three Newton sums used by the Python
and C# Vélu target check. A monic kernel is accumulated by multiplying
its linear factors; each new root updates its three leading lower
coefficients with the recurrence below. -/
namespace Cryptopals.SEAVeluNewtonThree

structure Head (F : Type*) where
  first : F
  second : F
  third : F

def push {F : Type*} [CommRing F] (h : Head F) (u : F) : Head F :=
  ⟨h.first - u, h.second - u * h.first, h.third - u * h.second⟩

def fromRoots {F : Type*} [CommRing F] : List F → Head F
  | [] => ⟨0, 0, 0⟩
  | u :: rest => push (fromRoots rest) u

def secondSum {F : Type*} [CommRing F] (h : Head F) : F :=
  h.first ^ 2 - 2 * h.second

def thirdSum {F : Type*} [CommRing F] (h : Head F) : F :=
  -h.first * secondSum h - h.second * (-h.first) - 3 * h.third

theorem from_roots_newton_sums
    {F : Type*} [CommRing F] (roots : List F) :
    let h := fromRoots roots;
    -h.first = roots.sum ∧
      secondSum h = (roots.map (· ^ 2)).sum ∧
      thirdSum h = (roots.map (· ^ 3)).sum := by
  induction roots with
  | nil =>
      simp [fromRoots, secondSum, thirdSum]
  | cons u rest ih =>
      rcases ih with ⟨hfirst, hsecond, hthird⟩
      dsimp [fromRoots, push, secondSum, thirdSum]
      simp only [List.sum_cons, List.map_cons]
      constructor
      · rw [← hfirst]
        ring
      constructor
      · rw [← hsecond]
        dsimp [secondSum]
        ring
      · rw [← hthird]
        dsimp [thirdSum, secondSum]
        ring

def targetFromHead
    {F : Type*} [CommRing F] (a b : F) (d : ℕ) (h : Head F) : F × F × F :=
  (a - 5 * (6 * secondSum h + 2 * a * d),
    b - 7 * (10 * thirdSum h + 6 * a * (-h.first) + 4 * b * d),
    -h.first)

theorem target_from_roots
    {F : Type*} [CommRing F] (a b : F) (roots : List F) :
    targetFromHead a b roots.length (fromRoots roots) =
      (a - 5 * (6 * (roots.map (· ^ 2)).sum +
          2 * a * roots.length),
        b - 7 * (10 * (roots.map (· ^ 3)).sum +
          6 * a * roots.sum + 4 * b * roots.length),
        roots.sum) := by
  obtain ⟨hfirst, hsecond, hthird⟩ := from_roots_newton_sums roots
  simp only [targetFromHead, hfirst, hsecond, hthird]

end Cryptopals.SEAVeluNewtonThree
