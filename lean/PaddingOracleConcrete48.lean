import Solution6_48
import PaddingOracleHistory
import Solution5_36

namespace Cryptopals.CompletePaddingOracle
open Cryptopals.ModularArithmetic Cryptopals.PaddingIntervals

/-- Fixed 768-bit challenge fixture; all integers are literal certificate inputs. -/
def concreteP : Nat := 36927586556731764634570850957468772658742610872233436046785346215665201055915891635373884268634063771934530262269953
def concreteQ : Nat := 31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079
def concreteN : Nat := 1159459824873251436205694752341063971886860521896273419613057911848626301662911594534283150911372842476418189171812984120799194257367473641092673966758168427109265266974941651188118449868916541305823781890549928382357654633948658287
def concreteD : Nat := 772973216582167624137129834894042647924573681264182279742038607899084201108607729689522100607581894984278792781208610530007041269698985996910417621028946722497353233900553242749236080708516660537901647663971295877315726251781696171
def concreteCiphertext : Nat := 694874065273813014715302252047165873013795632596490263026085260572015316988956420010280424287858443215576856134620646003583610955548113751843852795683056399845316523374440043331344039424517505624896454218487149671175535945327939406
def concretePlaintext : Nat := 386508883033554935582095837402519333690290540411791621765629543210637496422638239027251833974597296653386352245578365075519554956749165274854079803830030443996600658837262588889503356102615880990548207402085151260137549712684736479
def concreteConforming : Nat := 66824227413370540592759866494029184011099339101445683830717783286187605003122547472351012419047483740867564922111105759470612880022183469565444731922904880536709536846115480391618438931101665820840315705525398054994504105551150
def concreteB : Nat := 23689546086131422960647270026588478931532074235789438036179382904450240366918592625898413220651954314430049601701829119967217713075482397330387684250506304003974227539380644310764545984368872754291732775783027172102246808682496
def concreteBytes : List Cryptopals.FixedXor.Byte :=
  [0x00, 0x02, 0xd2, 0x22, 0x0a, 0x2b, 0x3e, 0x0c, 0x7c, 0x09, 0xac, 0x85, 0x1d, 0xb2, 0x52, 0x3b, 0xdc, 0xc4, 0x19, 0x6c, 0xf8, 0x8a, 0x24, 0xd4, 0x97, 0x0d, 0xf8, 0x0a, 0x66, 0x05, 0x1a, 0x9b, 0x2e, 0x29, 0xa4, 0xa8, 0x17, 0xc3, 0x26, 0xb0, 0x00, 0x43, 0x6f, 0x6d, 0x70, 0x6c, 0x65, 0x74, 0x65, 0x20, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x76, 0x61, 0x6c, 0x20, 0x72, 0x65, 0x63, 0x6f, 0x76, 0x65, 0x72, 0x79, 0x20, 0x6b, 0x65, 0x65, 0x70, 0x73, 0x20, 0x65, 0x76, 0x65, 0x72, 0x79, 0x20, 0x73, 0x75, 0x72, 0x76, 0x69, 0x76, 0x69, 0x6e, 0x67, 0x20, 0x72, 0x61, 0x6e, 0x67, 0x65, 0x2e]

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

end Cryptopals.CompletePaddingOracle
