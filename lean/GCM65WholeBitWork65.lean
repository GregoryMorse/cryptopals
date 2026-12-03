import GCM65FallbackWholeWork65
import GCM65ByteEditLength65
import GCM65MapBuildSourceJoin65
import GCM65ParametricQueryCallbackJoin65
import GCM65FallbackKnowledgeRankWork65
import GCM65ProvenanceBitWork65
import GCM65SolverBitWork65
import GCM65DependencyWork65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! One fixed-width manual work account for the complete certified Challenge
65 source route. Each array argument denotes the corresponding source-shaped
loop trace; the hypotheses are its checked dimensions and callback row
bounds. The result is a specified bit-position count, not a wall-clock bound
or a compiler-level equivalence theorem for Python/C#. -/
namespace Cryptopals.GCM65WholeBitWork65

open Cryptopals.GCM65FallbackWholeWork65
open Cryptopals.GCM65SourceChooser65
open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65ParametricQueryCallbackJoin65
open Cryptopals.GCM65ParametricControllerQueryTrace65
open Cryptopals.GCM65OracleCacheWork65
open Cryptopals.GCM65ByteEditLength65
open Cryptopals.GCM65PacketCallJoin65
open Cryptopals.GCM65AESPacketWork65
open Cryptopals.GCM65PacketWork65
open Cryptopals.GCM65MapBuildSourceJoin65
open Cryptopals.GCM65MapBuildCost65
open Cryptopals.GCM65FallbackKnowledgeRankWork65
open Cryptopals.GCM65ProvenanceBitWork65
open Cryptopals.GCM65HomogeneousCertificateWork65
open Cryptopals.GCM65SolverBitWork65
open Cryptopals.GCM65DependencyWork65
open Cryptopals.GF128Bit
open Cryptopals.TruncatedGCM

abbrev SourceFullCalls (short fullBaseline : List UInt8)
    (affineEdits fallbackEdits : Fin 17 -> Fin 16 -> UInt8)
    (affineAccepted : Bool) : List (List UInt8) :=
  challengeFullCalls fullBaseline
    (sourceEditBytes affineEdits (short ++ List.replicate 8 0))
    (sourceEditBytes fallbackEdits fullBaseline) affineAccepted

theorem whole_bit_work_cap (preferred : Preferred) (observe : Nat -> Bool)
    (sourceRows : Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (sourceMatrix sourceValues : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) -> Fin (sourceRows round attempt) -> Nat)
    (signatures : Fin (Rounds preferred observe) -> Fin 2 -> List Nat)
    (certRows certRanks certVectors basisCounts :
      Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (rankMatrix : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) ->
      Fin (sourceAttemptWidth (Counts preferred observe round) attempt) -> Nat)
    (callbackRows : Nat -> List Nat) (passes : List (List Nat))
    (encode : List UInt8 -> Word) (key : Word)
    (short fullBaseline : List UInt8)
    (affineEdits fallbackEdits : Fin 17 -> Fin 16 -> UInt8)
    (affineAccepted : Bool) (attemptDelta auditDelta : Word)
    (masks : Fin 2176 -> Nat)
    (certRowsBound : forall round attempt, certRows round attempt <= 3968)
    (certRanksBound : forall round attempt, certRanks round attempt <= 2176)
    (certVectorsBound : forall round attempt, certVectors round attempt <= 2176)
    (certNullity : forall round attempt,
      certRanks round attempt + certVectors round attempt = 2176)
    (basisBound : forall round attempt, basisCounts round attempt <= 2176)
    (callbackRowBound : forall index row,
      row ∈ callbackRows index -> row < 2 ^ 128)
    (callbackCountBound : forall index, (callbackRows index).length <= 256)
    (passCount : passes.length <=
      knowledgePassLimit (recoverWith (Policy preferred) observe).rounds)
    (passRows : forall rows, rows ∈ passes ->
      rows.length <= knowledgeRowLimit
        (recoverWith (Policy preferred) observe).rounds)
    (passBounded : forall rows, rows ∈ passes ->
      forall row, row ∈ rows -> row < 2 ^ 128)
    (shortSize : short.length = 16 * messageBlocks - 8)
    (baselineSize : fullBaseline.length = 16 * messageBlocks) :
    fallbackBitUnits preferred observe sourceRows sourceMatrix
      sourceValues signatures certRows certRanks certVectors basisCounts
      rankMatrix +
    (initialEffectBitUnits +
      pythonOracleBitUnits (recoveryDeltasWith (Policy preferred) observe) +
      callbackBitUnits (Policy preferred) observe callbackRows) +
    dependencySourceShapeBitUnits +
    (sourceShapeBitUnits 2176 Cryptopals.PackedAffineUnique65.matrix
      (fun _ : Fin 2176 => 0) +
     sourceShapeBitUnits 2176 Cryptopals.PackedAffineUnique65.matrix
      (Cryptopals.PackedAffineUnique65.values
        Cryptopals.PackedAffineLength65.lengthTarget)) +
    certificateCallBitUnits 2176 2176 0 +
    (challengeManualAesBitUnits +
      packetGhashUnits key (packetCalls encode short
        (SourceFullCalls short fullBaseline affineEdits fallbackEdits affineAccepted)) +
      challengePacketAuxBitUnits) +
    (squareUnits before + deltaUnits after +
      lengthMapUnits attemptDelta + lengthMapUnits auditDelta) +
    2176 * (pythonTransposeVisits attemptDelta +
      lengthTransposeVisits auditDelta) +
    knowledgeRankBitUnits passes + provenanceXorBitUnits masks <=
      2300000000000000 := by
  have fallback := fallback_bit_units_cap preferred observe
    sourceRows sourceMatrix sourceValues signatures certRows certRanks
    certVectors basisCounts rankMatrix certRowsBound certRanksBound
    certVectorsBound certNullity basisBound
  have query := python_shared_trace_bit_cap (Policy preferred) observe
    callbackRows callbackRowBound callbackCountBound
  have dependencies := dependency_source_shape_bit_units_exact
  have initialSolves := two_solve_source_shape_bit_cap
  have initialCertificate : certificateCallBitUnits 2176 2176 0 <=
      750000000000 := certificate_call_bit_units_cap 2176 2176 0
        (by decide) (by decide) (by decide) (by decide)
  have packets : challengeManualAesBitUnits +
      packetGhashUnits key (packetCalls encode short
        (SourceFullCalls short fullBaseline affineEdits fallbackEdits affineAccepted)) +
      challengePacketAuxBitUnits <= 1748000000000 := by
    simpa only [SourceFullCalls] using
      edited_challenge_packet_bit_units_cap encode key short fullBaseline
        affineEdits fallbackEdits affineAccepted shortSize baselineSize
  have mapBuild := challenge_map_multiply_units_cap attemptDelta auditDelta
  have transpose := challenge_python_transpose_visits_cap attemptDelta auditDelta
  have transposeBits : 2176 *
      (pythonTransposeVisits attemptDelta + lengthTransposeVisits auditDelta)
        <= 77649149952 := by omega
  have knowledge := knowledge_rank_bit_units_cap
    (recoverWith (Policy preferred) observe).rounds passes
    (source_policy_round_cap preferred observe) passCount passRows passBounded
  have provenance := provenance_xor_bit_units_cap masks
  omega

end Cryptopals.GCM65WholeBitWork65
