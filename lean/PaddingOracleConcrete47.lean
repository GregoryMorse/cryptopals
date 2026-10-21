import Solution6_47
import Solution5_36

namespace Cryptopals.SimplePaddingOracle
open Cryptopals.ModularArithmetic Cryptopals.PaddingIntervals

/-- The fixed 256-bit challenge fixture, represented without RSA library calls. -/
def fixtureP : Nat := 294907932490822037130105246899948425301
def fixtureQ : Nat := 255850293209732429486113666642217348801
def fixtureN : Nat := 75452280997652795166621208979203311123663963893275024729180665266443010414101
def fixtureD : Nat := 50301520665101863444414139319468874082075470445049646841709630901933896426667
def fixtureCiphertext : Nat := 38343418243451431127741602286262847985436093221042510086066124964065834727821
def fixturePlaintext : Nat := 3958964754392553096986853315277561803808253560839007044757330839897916227
def fixtureB : Nat := 1766847064778384329583297500742918515827483896875618958121606201292619776
def fixtureBytes : List Cryptopals.FixedXor.Byte :=
  [0x00, 0x02, 0x3d, 0x9e, 0x2a, 0x07, 0x45, 0xdd, 0x32, 0x04, 0xb6, 0x80, 0x25, 0x10, 0x49, 0x4f, 0x18, 0x12, 0x1c, 0x02, 0x00, 0x6b, 0x69, 0x63, 0x6b, 0x20, 0x69, 0x74, 0x2c, 0x20, 0x43, 0x43]

theorem fixture_modulus : fixtureP * fixtureQ = fixtureN := by decide +kernel
theorem fixture_rsa_exponent_relation :
    (3 * fixtureD) % ((fixtureP - 1) * (fixtureQ - 1)) = 1 := by decide +kernel
theorem fixture_ciphertext : powMod fixturePlaintext 3 fixtureN = fixtureCiphertext := by
  decide +kernel
theorem fixture_decrypts : powMod fixtureCiphertext fixtureD fixtureN = fixturePlaintext := by
  decide +kernel
theorem fixture_prefix :
    PrefixAccepted fixturePlaintext fixtureN fixtureB := by
  unfold PrefixAccepted fixturePlaintext fixtureN fixtureB
  decide +kernel
theorem fixture_bytes_decode :
    Cryptopals.SRP.decodeInteger fixtureBytes = fixturePlaintext := by
  decide +kernel
theorem fixture_padding_structure :
    fixtureBytes.take 2 = [0, 2] ∧
    (fixtureBytes.drop 2 |>.take 18).all (fun byte => byte != 0) = true ∧
    fixtureBytes.drop 20 = 0 :: Cryptopals.SingleByteXor.ascii "kick it, CC" := by
  decide +kernel
theorem fixture_message :
    fixtureBytes.drop 21 = Cryptopals.SingleByteXor.ascii "kick it, CC" := by
  decide +kernel

end Cryptopals.SimplePaddingOracle
