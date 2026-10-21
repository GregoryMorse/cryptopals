import Solution6_48
import PaddingOracleHistory
import Solution5_36

namespace Cryptopals.CompletePaddingOracle
open Cryptopals.ModularArithmetic Cryptopals.PaddingIntervals

/-- Fixed 768-bit challenge fixture; all integers are literal certificate inputs. -/
def concreteP : Nat := 34560074197842264993722563738711034496395820962512120888793686154464243765386287610495146152610096133528720893571317
def concreteQ : Nat := 31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079
def concreteN : Nat := 1085124193412308650013680827250083890776371740262901346399671776346793804909172716588844521799175288591451197953874807592504449799810091050084861514264323581482919694870360668294454596503595765889295931424331254479168805693904682043
def concreteD : Nat := 723416128941539100009120551500055927184247826841934230933114517564529203272781811059229681199450192394300798635916494422818784224327158168430021824525158389939729333374271248593500979103163163329566333178569529253615430831331511099
def concreteCiphertext : Nat := 850215688967009434673962410285371536757175811397624387583213987637708717150870757481349948769145826799865900110510742105413216612493543403527566864176261877567669273691177263046840500086756863857790531881292742133279620962884418671
def concretePlaintext : Nat := 361731345205545049486892742399166317291324543430460807490250894937398866033407367530415014451589287984193024409520109878871538194130644972879870753361497720649551448476784021492510856790130733453273467090403178627434486933928102691
def concreteConforming : Nat := 69842204326498446997399947415061097601890028481076071080908465402793191049386002400521555592575361127875274685522044110164782581843868554750745820169580465734650559991396183077973866796434470524469846878281403134655107879626030
def concreteB : Nat := 23689546086131422960647270026588478931532074235789438036179382904450240366918592625898413220651954314430049601701829119967217713075482397330387684250506304003974227539380644310764545984368872754291732775783027172102246808682496
def concreteBytes : List Cryptopals.FixedXor.Byte :=
  [0x00, 0x02, 0xf2, 0xbf, 0x21, 0x05, 0x79, 0x87, 0x80, 0xf6, 0x7b, 0xf1, 0xff, 0x35, 0x31, 0x9f, 0x08, 0x11, 0xdb, 0xe9, 0x54, 0x58, 0xd6, 0xdf, 0xf9, 0xd9, 0x60, 0xeb, 0xe4, 0x11, 0xd6, 0xaa, 0x0e, 0x15, 0xd3, 0x4b, 0x2e, 0x90, 0xbb, 0x0f, 0x00, 0x43, 0x6f, 0x6d, 0x70, 0x6c, 0x65, 0x74, 0x65, 0x20, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x76, 0x61, 0x6c, 0x20, 0x72, 0x65, 0x63, 0x6f, 0x76, 0x65, 0x72, 0x79, 0x20, 0x6b, 0x65, 0x65, 0x70, 0x73, 0x20, 0x65, 0x76, 0x65, 0x72, 0x79, 0x20, 0x73, 0x75, 0x72, 0x76, 0x69, 0x76, 0x69, 0x6e, 0x67, 0x20, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x2e]

theorem concrete_modulus : concreteP * concreteQ = concreteN := by decide +kernel
theorem concrete_inverse_exponent :
    (3 * concreteD) % ((concreteP - 1) * (concreteQ - 1)) = 1 := by decide +kernel
theorem concrete_encryption :
    powMod concretePlaintext 3 concreteN = concreteCiphertext := by decide +kernel
theorem concrete_decryption :
    powMod concreteCiphertext concreteD concreteN = concretePlaintext := by decide +kernel
theorem concrete_blinding :
    concretePlaintext * 3 % concreteN = concreteConforming := by decide +kernel
theorem concrete_initial_rejected :
    ¬ PrefixAccepted concretePlaintext concreteN concreteB := by
  unfold PrefixAccepted concretePlaintext concreteN concreteB
  decide +kernel
theorem concrete_first_candidate_rejected :
    ¬ PrefixAccepted (concretePlaintext * 2) concreteN concreteB := by
  unfold PrefixAccepted concretePlaintext concreteN concreteB
  decide +kernel
theorem concrete_factor_three_accepted :
    PrefixAccepted (concretePlaintext * 3) concreteN concreteB := by
  unfold PrefixAccepted concretePlaintext concreteN concreteB
  decide +kernel
theorem concrete_bytes_decode :
    Cryptopals.SRP.decodeInteger concreteBytes = concreteConforming := by decide +kernel
theorem concrete_padding_structure :
    concreteBytes.take 2 = [0, 2] ∧
    (concreteBytes.drop 2 |>.take 38).all (fun byte => byte != 0) = true ∧
    concreteBytes.drop 40 = 0 :: Cryptopals.SingleByteXor.ascii
      "Complete interval recovery keeps every surviving range." := by
  decide +kernel

/-- First actual split in the 768-bit run: the only admissible quotients are 3 and 4. -/
def splitBefore : Interval := (47379092172262845921294540053176957863064148471578876072358765808900480733837185251796826441303908628860099203403658239934435426150964794660775368501012608007948455078761288621529091968737745508583465551566054344204493617364992, 71068638258394268881941810079765436794596222707368314108538148713350721100755777877695239661955862943290148805105487359901653139226447191991163052751518912011922682618141932932293637953106618262875198327349081516306740426047487)
def splitLeft : Interval := (52381733271048114386415713720317706913930911452294130431793262660201298757936731462827208634613618614967214616091070129943896566822044540693976400176376902829644832224144956654630644889662676762138707243009353953334791490881950, 52382114450588664869503836383477045725782162209747882594984937040437258889242114075182005223614401455192393705516340481831647857574974248526848421604005314143025857747533309950703097173661910347656411621795087734424643171496107)
def splitRight : Interval := (69842056908370452193162203184984050010673714764756339133596567293444424923045386875533080453484302926472833428504579938666694561927439582370053852616750262897272425949934373342125891663550746625839806738155316083719820867433162, 69842438087911002676250325848143388822524965522210091296788241673680385054350769487887877042485085766698012517929850290554445852680369290202925874044378674210653451473322726638198343947549980211357511116941049864809672548047318)

theorem split_quotient_bounds :
    ceilDiv (splitBefore.1 * 62148 - (3 * concreteB - 1)) concreteN = 3 ∧
    (splitBefore.2 * 62148 - 2 * concreteB) / concreteN = 4 := by
  decide +kernel
theorem split_refinement :
    refineRange splitBefore 62148 3 concreteN concreteB = splitLeft ∧
    refineRange splitBefore 62148 4 concreteN concreteB = splitRight := by
  decide +kernel
theorem split_disjoint : splitLeft.2 + 1 < splitRight.1 := by decide +kernel
theorem conforming_in_right : Contains splitRight concreteConforming := by
  unfold Contains splitRight concreteConforming
  decide +kernel

/-- Exactly two disjoint ranges survive this real oracle observation. -/
theorem concrete_split_exact (candidate : Int) :
    PaddingOracleHistory.CandidateAfter [splitBefore] 62148 concreteN concreteB candidate ↔
      PaddingOracleHistory.ContainsAny [splitLeft, splitRight] candidate := by
  constructor
  · rintro ⟨interval, member, quotient, _, lower, upper, inside⟩
    have equal : interval = splitBefore := by simpa using member
    subst interval
    rw [split_quotient_bounds.1] at lower
    rw [split_quotient_bounds.2] at upper
    have choice : quotient = 3 ∨ quotient = 4 := by omega
    rcases choice with h | h
    · exact ⟨splitLeft, by simp, by simpa [h, split_refinement.1] using inside⟩
    · exact ⟨splitRight, by simp, by simpa [h, split_refinement.2] using inside⟩
  · rintro ⟨interval, member, inside⟩
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with h | h
    · subst interval
      exact ⟨splitBefore, by simp, 3, by decide, by rw [split_quotient_bounds.1]; omega,
        by rw [split_quotient_bounds.2]; omega, by simpa [split_refinement.1] using inside⟩
    · subst interval
      exact ⟨splitBefore, by simp, 4, by decide, by rw [split_quotient_bounds.1]; omega,
        by rw [split_quotient_bounds.2]; omega, by simpa [split_refinement.2] using inside⟩

end Cryptopals.CompletePaddingOracle
