import Solution5_39
import IntegerRoots

namespace Cryptopals.RSABroadcast
open Cryptopals.ModularArithmetic Cryptopals.RSA Cryptopals.IntegerRoots

def inverseNat (a modulus : Nat) := (inverse a modulus).toNat

theorem inverse_nat_correct (a modulus : Nat) (large : 1 < modulus)
    (coprime : Nat.Coprime a modulus) : a * inverseNat a modulus % modulus = 1 := by
  have result := inverse_correct a modulus large coprime
  have nonnegative := (inverse_bounds a modulus (by omega)).1
  apply Int.ofNat_inj.mp
  change ((a * inverseNat a modulus % modulus : Nat) : Int) = (1 : Int)
  rw [Int.natCast_emod, Int.natCast_mul]
  unfold inverseNat
  rw [Int.toNat_of_nonneg nonnegative]
  exact result

def rawCRT (n0 n1 n2 c0 c1 c2 : Nat) :=
  c0 * (n1 * n2 * inverseNat (n1 * n2) n0) +
  c1 * (n0 * n2 * inverseNat (n0 * n2) n1) +
  c2 * (n0 * n1 * inverseNat (n0 * n1) n2)
def crt (n0 n1 n2 c0 c1 c2 : Nat) := rawCRT n0 n1 n2 c0 c1 c2 % (n0 * n1 * n2)

theorem raw_residue_first (n0 n1 n2 c0 c1 c2 : Nat)
    (large : 1 < n0) (coprime : Nat.Coprime (n1 * n2) n0) :
    rawCRT n0 n1 n2 c0 c1 c2 % n0 = c0 % n0 := by
  unfold rawCRT
  have diagonal := inverse_nat_correct (n1 * n2) n0 large coprime
  have off1 : n0 * n2 * inverseNat (n0 * n2) n1 % n0 = 0 := by simp [Nat.mul_mod]
  have off2 : n0 * n1 * inverseNat (n0 * n1) n2 % n0 = 0 := by simp [Nat.mul_mod]
  simp only [Nat.add_mod, Nat.mod_mod]
  rw [Nat.mul_mod c0, Nat.mul_mod c1, Nat.mul_mod c2,
    diagonal, off1, off2]
  simp

theorem raw_residue_second (n0 n1 n2 c0 c1 c2 : Nat)
    (large : 1 < n1) (coprime : Nat.Coprime (n0 * n2) n1) :
    rawCRT n0 n1 n2 c0 c1 c2 % n1 = c1 % n1 := by
  unfold rawCRT
  have diagonal := inverse_nat_correct (n0 * n2) n1 large coprime
  have off0 : n1 * n2 * inverseNat (n1 * n2) n0 % n1 = 0 := by simp [Nat.mul_mod]
  have off2 : n0 * n1 * inverseNat (n0 * n1) n2 % n1 = 0 := by simp [Nat.mul_mod]
  simp only [Nat.add_mod, Nat.mod_mod]
  rw [Nat.mul_mod c0, Nat.mul_mod c1, Nat.mul_mod c2,
    diagonal, off0, off2]
  simp

theorem raw_residue_third (n0 n1 n2 c0 c1 c2 : Nat)
    (large : 1 < n2) (coprime : Nat.Coprime (n0 * n1) n2) :
    rawCRT n0 n1 n2 c0 c1 c2 % n2 = c2 % n2 := by
  unfold rawCRT
  have diagonal := inverse_nat_correct (n0 * n1) n2 large coprime
  have off0 : n1 * n2 * inverseNat (n1 * n2) n0 % n2 = 0 := by simp [Nat.mul_mod]
  have off1 : n0 * n2 * inverseNat (n0 * n2) n1 % n2 = 0 := by simp [Nat.mul_mod]
  simp only [Nat.add_mod, Nat.mod_mod]
  rw [Nat.mul_mod c0, Nat.mul_mod c1, Nat.mul_mod c2,
    diagonal, off0, off1]
  simp

theorem crt_residues (n0 n1 n2 c0 c1 c2 : Nat)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2) :
    crt n0 n1 n2 c0 c1 c2 % n0 = c0 % n0 ∧
    crt n0 n1 n2 c0 c1 c2 % n1 = c1 % n1 ∧
    crt n0 n1 n2 c0 c1 c2 % n2 = c2 % n2 := by
  have d0 : n0 ∣ n0 * n1 * n2 := ⟨n1 * n2, by simp [Nat.mul_assoc]⟩
  have d1 : n1 ∣ n0 * n1 * n2 := ⟨n0 * n2, by simp [Nat.mul_comm, Nat.mul_left_comm]⟩
  have d2 : n2 ∣ n0 * n1 * n2 := Nat.dvd_mul_left _ _
  unfold crt
  rw [Nat.mod_mod_of_dvd _ d0, Nat.mod_mod_of_dvd _ d1, Nat.mod_mod_of_dvd _ d2]
  exact ⟨raw_residue_first _ _ _ _ _ _ large0
      ((Nat.coprime_mul_iff_left).mpr ⟨cop01.symm, cop02.symm⟩),
    raw_residue_second _ _ _ _ _ _ large1
      ((Nat.coprime_mul_iff_left).mpr ⟨cop01, cop12.symm⟩),
    raw_residue_third _ _ _ _ _ _ large2
      ((Nat.coprime_mul_iff_left).mpr ⟨cop02, cop12⟩)⟩

theorem crt_bounded (n0 n1 n2 c0 c1 c2 : Nat) (positive : 0 < n0 * n1 * n2) :
    crt n0 n1 n2 c0 c1 c2 < n0 * n1 * n2 := Nat.mod_lt _ positive

theorem residues_unique (n0 n1 n2 left right : Nat)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (leftBound : left < n0 * n1 * n2) (rightBound : right < n0 * n1 * n2)
    (same0 : left % n0 = right % n0) (same1 : left % n1 = right % n1)
    (same2 : left % n2 = right % n2) : left = right := by
  have productCop := Nat.coprime_mul_iff_left.mpr ⟨cop02, cop12⟩
  have forward := productCop.mul_dvd_of_dvd_of_dvd
    (cop01.mul_dvd_of_dvd_of_dvd (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same0))
      (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same1)))
    (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same2))
  have backward := productCop.mul_dvd_of_dvd_of_dvd
    (cop01.mul_dvd_of_dvd_of_dvd (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same0.symm))
      (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same1.symm)))
    (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq same2.symm))
  have := Nat.eq_zero_of_dvd_of_lt forward (by omega : left - right < n0 * n1 * n2)
  have := Nat.eq_zero_of_dvd_of_lt backward (by omega : right - left < n0 * n1 * n2)
  omega

theorem reconstruct (n0 n1 n2 value : Nat)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (inside : value < n0 * n1 * n2) :
    crt n0 n1 n2 (value % n0) (value % n1) (value % n2) = value := by
  have positive : 0 < n0 * n1 * n2 :=
    Nat.mul_pos (Nat.mul_pos (by omega) (by omega)) (by omega)
  have residues := crt_residues n0 n1 n2 (value % n0) (value % n1) (value % n2)
    large0 large1 large2 cop01 cop02 cop12
  apply residues_unique _ _ _ _ _ cop01 cop02 cop12
    (crt_bounded _ _ _ _ _ _ positive) inside
  · simpa using residues.1
  · simpa using residues.2.1
  · simpa using residues.2.2

theorem message_cube_bounded (message n0 n1 n2 : Nat)
    (bound0 : message < n0) (bound1 : message < n1) (bound2 : message < n2) :
    message^3 < n0 * n1 * n2 := by
  have first : message * message < n0 * n1 :=
    Nat.mul_lt_mul_of_le_of_lt (Nat.le_of_lt bound0) bound1 (by omega)
  have positive : 0 < n0 * n1 := Nat.mul_pos (by omega) (by omega)
  have second := Nat.mul_lt_mul_of_le_of_lt (Nat.le_of_lt first) bound2 positive
  simpa [Nat.pow_succ] using second

theorem recover_broadcast (n0 n1 n2 message : Nat)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (bound0 : message < n0) (bound1 : message < n1) (bound2 : message < n2) :
    cubeRoot (crt n0 n1 n2 (powMod message 3 n0) (powMod message 3 n1) (powMod message 3 n2)) =
      message := by
  rw [powMod_eq, powMod_eq, powMod_eq,
    reconstruct _ _ _ _ large0 large1 large2 cop01 cop02 cop12
      (message_cube_bounded _ _ _ _ bound0 bound1 bound2), exact_cube]

/-- The official final sentence's omitted reduction gives a different integer root. -/
theorem official_reduction_erratum :
    rawCRT 5 7 11 3 1 8 = 2703 ∧ crt 5 7 11 3 1 8 = 8 ∧
    cubeRoot (rawCRT 5 7 11 3 1 8) = 13 ∧ cubeRoot (crt 5 7 11 3 1 8) = 2 := by
  decide +kernel

def run : IO Unit := IO.println s!"CRT broadcast: recovered {cubeRoot (crt 5 7 11 3 1 8)}"
end Cryptopals.RSABroadcast
