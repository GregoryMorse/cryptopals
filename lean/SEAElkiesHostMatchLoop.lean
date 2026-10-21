import SEAElkiesSignedScanLoop

set_option autoImplicit false

/-! The source hosts append positive, then negative, comparison matches
to one mutable list at each scalar. This fold is separate from the
filter/product specification used by the signed-scan theorem. -/
namespace Cryptopals.SEAElkiesHostMatchLoop

open SEAElkiesSignedScan SEAElkiesSignedScanLoop

def appendHit (acc : List Nat) (hit : Bool) (scalar : Nat) : List Nat :=
  if hit then acc ++ [scalar] else acc

def sourceStep (d : Nat) (compare : Fin d × Bool → Bool)
    (acc : List Nat) (index : Fin d) : List Nat :=
  appendHit
    (appendHit acc (compare (index, true))
      (signedScalar d (index, true)))
    (compare (index, false)) (signedScalar d (index, false))

def sourceLoopMatches (d : Nat) (compare : Fin d × Bool → Bool) : List Nat :=
  (List.finRange d).foldl (sourceStep d compare) []

def sourceLoopResult (d : Nat) (compare : Fin d × Bool → Bool) : Option Nat :=
  match sourceLoopMatches d compare with
  | [scalar] => some scalar
  | _ => none

/-- The hosts test `len(matches) == 1` / `matches.Count == 1` and then
read the first entry. -/
def sourceCountResult (d : Nat) (compare : Fin d × Bool → Bool) : Option Nat :=
  let acc := sourceLoopMatches d compare
  if acc.length == 1 then acc.head? else none

private def fragment (d : Nat) (compare : Fin d × Bool → Bool)
    (index : Fin d) : List Nat :=
  (([(index, true), (index, false)] : List (Fin d × Bool)).filter compare).map
    (signedScalar d)

private theorem step_append_fragment (d : Nat)
    (compare : Fin d × Bool → Bool) (acc : List Nat) (index : Fin d) :
    sourceStep d compare acc index =
      acc ++ fragment d compare index := by
  cases positive : compare (index, true) <;>
    cases negative : compare (index, false) <;>
    simp [sourceStep, appendHit, fragment, positive, negative,
      List.append_assoc]

private theorem foldl_step (d : Nat)
    (compare : Fin d × Bool → Bool)
    (indices : List (Fin d)) (acc : List Nat) :
    indices.foldl (sourceStep d compare) acc =
      acc ++ indices.flatMap (fragment d compare) := by
  induction indices generalizing acc with
  | nil => simp
  | cons index rest ih =>
      rw [List.foldl_cons, step_append_fragment, ih]
      simp [List.flatMap_cons, List.append_assoc]

private theorem product_matches (d : Nat)
    (compare : Fin d × Bool → Bool) (indices : List (Fin d)) :
    ((indices.product [true, false]).filter compare).map
      (signedScalar d) = indices.flatMap (fragment d compare) := by
  induction indices with
  | nil => simp
  | cons index rest ih =>
      change
        (([(index, true), (index, false)] ++
          rest.product [true, false]).filter compare).map (signedScalar d) =
          fragment d compare index ++ rest.flatMap (fragment d compare)
      rw [List.filter_append, List.map_append, ih]
      rfl

theorem source_loop_matches_eq (d : Nat)
    (compare : Fin d × Bool → Bool) :
    sourceLoopMatches d compare = sourceMatches d compare := by
  rw [sourceLoopMatches, foldl_step]
  simp only [List.nil_append]
  exact (product_matches d compare (List.finRange d)).symm

theorem source_loop_result_eq (d : Nat)
    (compare : Fin d × Bool → Bool) :
    sourceLoopResult d compare = sourceResult d compare := by
  rw [sourceLoopResult, source_loop_matches_eq]
  rfl

theorem source_count_result_eq (d : Nat)
    (compare : Fin d × Bool → Bool) :
    sourceCountResult d compare = sourceResult d compare := by
  rw [← source_loop_result_eq]
  unfold sourceCountResult sourceLoopResult
  cases selected : sourceLoopMatches d compare with
  | nil => simp
  | cons scalar rest =>
      cases rest with
      | nil => simp
      | cons other tail => simp

end Cryptopals.SEAElkiesHostMatchLoop
