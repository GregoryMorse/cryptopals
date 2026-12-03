import RSA61PairBuildBitWork

set_option autoImplicit false
set_option Elab.async false

/-! A source-equivalent, fully charged *search-phase* companion. It
includes the four sieve passes, pair product/filter builds, every tested
candidate's two factor products, modular powers, trial divisions, lower
quotients, final reduction and bounded Boolean/list administration.
Post-selection logarithm, CRT, inverse and curve arithmetic are separate. -/
namespace Cryptopals.RSA61FullSearchBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61FindWork
open RSA61FindBitWork
open RSA61AdmissionBitWork
open RSA61AdmissionAdminBitWork
open RSA61CandidateProductBitWork
open RSA61PairBuildBitWork

def fullAdmission (base : List Nat) (pair : Nat × Nat)
    (witness : Nat) : Bool × Nat :=
  let bits := admittedBits base pair witness
  let products := productPrice (factorList base pair)
  (bits.1, bits.2 + 2 * products + adminPrice base pair)

theorem full_admission_cost_eq (base : List Nat) (pair : Nat × Nat)
    (witness : Nat) :
    (fullAdmission base pair witness).2 =
      (admittedBits base pair witness).2 +
        2 * productPrice (factorList base pair) + adminPrice base pair := by
  rfl

theorem full_admission_value (base : List Nat) (pair : Nat × Nat)
    (witness : Nat) :
    (fullAdmission base pair witness).1 = admitted base pair witness := by
  simp only [fullAdmission, admitted_bits_value]

def fullSearch (base pool : List Nat) (witness : Nat) :
    Option (Nat × Nat) × Nat :=
  let built := pairBuildCounted pool
  let found := findCounted (fun pair => fullAdmission base pair witness) built.1
  (found.1, built.2 + found.2)

theorem full_search_value (base pool : List Nat) (witness : Nat) :
    (fullSearch base pool witness).1 =
      (pairScan pool).find? (fun pair => admitted base pair witness) := by
  change (findCounted (fun pair => fullAdmission base pair witness)
    (pairBuildCounted pool).1).1 = _
  rw [pair_build_value, find_counted_value]
  simp only [full_admission_value]

theorem full_search_cost_eq (base pool : List Nat) (witness : Nat) :
    (fullSearch base pool witness).2 =
      (pairBuildCounted pool).2 +
        (findCounted (fun pair => fullAdmission base pair witness)
          (pairScan pool)).2 := by
  simp only [fullSearch, pair_build_value]

theorem p_full_value : (fullSearch baseP poolP 5).1 = firstP := by
  exact full_search_value baseP poolP 5

theorem q_full_value : (fullSearch baseQ poolQ 2).1 = firstQ := by
  exact full_search_value baseQ poolQ 2

theorem p_full_admission_work (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    (fullAdmission baseP pair 5).2 ≤ 3974574330 := by
  have bits := p_admission_bits_le pair inside
  have product := p_candidate_product_price pair inside
  have admin := p_admin_price_le pair inside
  rw [full_admission_cost_eq]
  omega

theorem q_full_admission_work (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    (fullAdmission baseQ pair 2).2 ≤ 3974574330 := by
  have bits := q_admission_bits_le pair inside
  have product := q_candidate_product_price pair inside
  have admin := q_admin_price_le pair inside
  rw [full_admission_cost_eq]
  omega

theorem p_full_search_work :
    (fullSearch baseP poolP 5).2 ≤
      1001 * 1001 * (3974574330 + 100) := by
  have charged := find_counted_work_le
    (fun pair => fullAdmission baseP pair 5) (pairScan poolP) 3974574330
    (fun pair inside => p_full_admission_work pair inside)
  have poolCap : poolP.length ≤ 1001 := pool_length_le 57500 1001
  have scanLength : (pairScan poolP).length ≤ 1001 * 1001 :=
    (pair_scan_length_le poolP).trans (Nat.mul_le_mul poolCap poolCap)
  have pairCost := p_pair_build_work_le
  rw [full_search_cost_eq]
  omega

theorem q_full_search_work :
    (fullSearch baseQ poolQ 2).2 ≤
      1001 * 1001 * (3974574330 + 100) := by
  have charged := find_counted_work_le
    (fun pair => fullAdmission baseQ pair 2) (pairScan poolQ) 3974574330
    (fun pair inside => q_full_admission_work pair inside)
  have poolCap : poolQ.length ≤ 1001 := pool_length_le 59000 1001
  have scanLength : (pairScan poolQ).length ≤ 1001 * 1001 :=
    (pair_scan_length_le poolQ).trans (Nat.mul_le_mul poolCap poolCap)
  have pairCost := q_pair_build_work_le
  rw [full_search_cost_eq]
  omega

/-- The four generated sieve map/filter passes charge 100 bit positions
per source candidate for list/guard administration; the two six-item
base-list takes charge twelve more positions at the same rate. -/
def sieveAdministration : Nat := (72 + 52 + 1001 + 1001 + 12) * 100

theorem search_phase_bit_work_le :
    (fullSearch baseP poolP 5).2 + (fullSearch baseQ poolQ 2).2 +
      sieveBitWork + sieveAdministration ≤ 7965055682378260 := by
  have p := p_full_search_work
  have q := q_full_search_work
  have sieve := sieve_bit_work_le
  have admin : sieveAdministration = 213800 := by decide
  have adminLe : sieveAdministration ≤ 213800 := le_of_eq admin
  exact (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add p q) sieve)
    adminLe).trans (by norm_num)

end Cryptopals.RSA61FullSearchBitWork
