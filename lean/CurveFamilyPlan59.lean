import CurveFamilyReadout59
import CurveTrialCertificates59

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536

namespace Cryptopals.CurveFamilyPlan59
open CurveFamilyReadout59

def scalarBound : Nat := 29246302889428143187362802287225875743

/-- Counts are data returned by the selected counter, not a function supplied
by the caller. The three public reference values have separate certificates. -/
def candidates (counts : List (Nat × Nat)) : List Query :=
  counts.flatMap fun pair =>
    ((SubgroupPlan57.trialFrom 65535 32768 2 pair.2).filter (fun order =>
      decide (2 < order ∧ SubgroupArithmetic57.gcdLoop order (pair.2 / order) = 1))).map (pair.1, ·)

def distinctOrders : List Query → List Nat → List Query
  | [], _ => []
  | query :: rest, seen =>
      if query.2 ∈ seen then distinctOrders rest seen
      else query :: distinctOrders rest (query.2 :: seen)

def boundedPrefix (bound : Nat) : List Query → Nat → List Query
  | [], _ => []
  | query :: rest, product =>
      if bound < product * query.2 then [query]
      else query :: boundedPrefix bound rest (product * query.2)

def plan (counts : List (Nat × Nat)) : List Query :=
  boundedPrefix scalarBound (distinctOrders (candidates counts) []) 1

/-- Public specification data; the final entry must join these to the actual
certified counter outputs before challenge acceptance. -/
def referenceCounts : List (Nat × Nat) :=
  [(210, 233970423115425145550826547352470124412),
   (504, 233970423115425145544350131142039591210),
   (727, 233970423115425145545378039958152057148)]

def referenceOrder (label : Nat) : Nat := (referenceCounts.lookup label).getD 0

attribute [local irreducible] SubgroupPlan57.trialFrom

set_option maxHeartbeats 0 in
theorem reference_plan : plan referenceCounts =
    [(210,3),(210,11),(210,23),(210,31),(210,89),(210,4999),(210,28411),(210,45361),
     (504,5),(504,7),(504,61),(504,12157),(504,34693),(727,37),(727,67),(727,607),(727,1979)] := by
  unfold plan candidates referenceCounts
  simp only [List.flatMap_cons, List.flatMap_nil]
  rw [CurveTrialCertificates59.trial_210, CurveTrialCertificates59.trial_504,
    CurveTrialCertificates59.trial_727]
  decide +kernel

theorem reference_sizes :
    (plan referenceCounts).length = 17 ∧ (moduli (plan referenceCounts)).sum = 128541 ∧
    (moduli (plan referenceCounts)).foldl Nat.lcm 1 = 36176197638476548995697030087481175842505 := by
  rw [reference_plan]
  decide +kernel

theorem reference_wide : scalarBound ≤ (moduli (plan referenceCounts)).foldl Nat.lcm 1 := by
  rw [reference_sizes.2.2]
  decide +kernel

theorem selected_order_primes : ∀ query ∈ plan referenceCounts, query.2.Prime := by
  intro query member
  rw [reference_plan] at member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals norm_num

theorem selected_projection_admissions : ∀ query ∈ plan referenceCounts,
    query.2 ∣ referenceOrder query.1 ∧ query.2.Coprime (referenceOrder query.1 / query.2) := by
  rw [reference_plan]
  decide +kernel

theorem prefix_length (bound : Nat) (queries : List Query) (product : Nat) :
    (boundedPrefix bound queries product).length ≤ queries.length := by
  induction queries generalizing product with
  | nil => simp [boundedPrefix]
  | cons query rest ih =>
      simp only [boundedPrefix]
      split
      · simp
      · simpa only [List.length_cons] using Nat.add_le_add_right (ih _) 1

theorem distinct_length (queries : List Query) (seen : List Nat) :
    (distinctOrders queries seen).length ≤ queries.length := by
  induction queries generalizing seen with
  | nil => simp [distinctOrders]
  | cons query rest ih =>
      simp only [distinctOrders]
      split
      · exact (ih _).trans (by simp)
      · simpa only [List.length_cons] using Nat.add_le_add_right (ih _) 1

end Cryptopals.CurveFamilyPlan59
