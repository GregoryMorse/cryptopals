import ConcreteChallenge60Sign

/-! Kernel-checked checkpoints of the exact 128-bit projective ladder for
    Challenge 60's published scalar and literal input `u = 4`. -/
namespace Cryptopals.ConcreteChallenge60Ladder

open Cryptopals.ConcreteCurve Cryptopals.MontgomeryLadder

private def secret : Nat := 21483256643308447154063720556140949517
private def bits : List Bool := msbBits secret 128
private def chunk (i : Nat) : List Bool := (bits.drop (16 * i)).take 16
private abbrev State := (F × F) × (F × F)
private def start : State := ((1, 0), (4, 1))
private def checkpoint1 : State :=
  ((189162172936338990554443692320436183702,
    152497875947246726199247144578754023094),
   (83051074219472438886780739138402399295,
    213394402850600842087435669826090543531))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_1 :
    (chunk 0).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      start = checkpoint1 := by
  decide +kernel

private def checkpoint2 : State :=
  ((227005788959739932126561398490426010140,
    217507887694687751539492410328667764416),
   (47174737659760838576776538600317267205,
    127347145993156778859723470295314658118))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_2 :
    (chunk 1).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint1 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : State :=
  ((74933194380099738887766407191770690965,
    33800697439503747477544898189845518533),
   (45297382983010944765587561862734872709,
    131239795954551239619901391660662493699))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_3 :
    (chunk 2).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint2 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : State :=
  ((87006729857238582091297065531616275765,
    221832644137145279621349355359298298443),
   (112727008775841906498314607399853101141,
    64238880533197347057666970171553848987))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_4 :
    (chunk 3).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint3 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : State :=
  ((222932709649400813884710062491397074617,
    66978772814197356672590857234001594605),
   (226566070127803272589255020874619002585,
    155222323982742890793775571317613439072))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_5 :
    (chunk 4).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint4 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : State :=
  ((64760511944811633644725761854493756964,
    139345927303028750801813298857422237364),
   (125557122463263408475482250894248373906,
    76511975288296813297405748347530218280))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_6 :
    (chunk 5).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint5 = checkpoint6 := by
  decide +kernel

private def checkpoint7 : State :=
  ((35029693621766995952257714947315876567,
    231731445755394640769831350945583737630),
   (23290845225028759878960362595472560858,
    227734454830156398478619095692360262990))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_7 :
    (chunk 6).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint6 = checkpoint7 := by
  decide +kernel

private def checkpoint8 : State :=
  ((230584090131882532614479347038275655764,
    13435287555117612759292702646365986777),
   (49795137458380934168890488361852123444,
    146101703183664802440141022648228270985))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem checkpoint_8 :
    (chunk 7).foldl (fun state bit => ladderStepHost (534 : F) 4 bit state)
      checkpoint7 = checkpoint8 := by
  decide +kernel

private theorem bits_eq_chunks :
    bits = chunk 0 ++ chunk 1 ++ chunk 2 ++ chunk 3 ++
      chunk 4 ++ chunk 5 ++ chunk 6 ++ chunk 7 := by
  decide

theorem published_ladder_state :
    hostLadderState (534 : F) 4 secret 128 = checkpoint8 := by
  change bits.foldl
    (fun state bit => ladderStepHost (534 : F) 4 bit state) start = checkpoint8
  rw [bits_eq_chunks]
  simp only [List.foldl_append]
  rw [checkpoint_1, checkpoint_2, checkpoint_3, checkpoint_4,
    checkpoint_5, checkpoint_6, checkpoint_7, checkpoint_8]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_ladder_result :
    hostLadderX (534 : F) 4 secret 128 =
      33407133942594385279496758289641340882 := by
  rw [hostLadderX, published_ladder_state]
  have cardLarge : 2 < Fintype.card F := by
    rw [Cryptopals.StepanovPremises.field_card]
    decide
  rw [hostProjectiveX_correct cardLarge]
  have finite : checkpoint8.1.2 ≠ 0 := by decide
  simp only [projectiveX, ite_eq_right finite, Option.getD_some]
  apply (div_eq_iff finite).mpr
  decide +kernel

theorem published_ladder_result_literal :
    hostLadderX (534 : F) 4
      21483256643308447154063720556140949517 128 =
      33407133942594385279496758289641340882 :=
  published_ladder_result

end Cryptopals.ConcreteChallenge60Ladder
