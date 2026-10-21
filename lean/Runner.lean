import Solution1_1
import Solution1_2
import Solution1_3
import Solution1_4
import Solution1_5
import Solution1_6
import Solution1_7
import Solution1_8
import Solution2_9
import Solution2_10
import Solution2_11
import Solution2_12
import Solution2_13
import Solution2_14
import Solution2_15
import Solution2_16
import Solution3_17
import Solution3_18
import Solution3_19
import Solution3_20
import Solution3_21
import Solution3_22
import Solution3_23
import Solution3_24
import Solution4_25
import Solution4_26
import Solution4_27
import Solution4_28
import Solution4_29
import Solution4_30
import Solution4_31
import Solution4_32
import Solution5_33
import Solution5_34
import Solution5_35
import Solution5_36
import Solution5_37
import Solution5_38
import Solution5_39
import Solution5_40
import Solution6_41
import Solution6_42
import Solution6_43
import Solution6_44
import Solution6_45
import Solution6_46
import Solution6_47
import Solution6_48
import Solution7_49
import Solution7_50
import Solution7_51
import Solution7_52
import Solution7_53
import Solution7_54
import Solution7_55
import Solution7_56
import Solution8_57
import Solution8_58
import Solution8_59
import Solution8_60
import Solution8_61
import Solution8_62
import Solution8_63
import Solution8_64
import Solution8_65
import Solution8_66
/-! Run each challenge's checked model example. All proof libraries can be
imported and audited together. Example scope is documented in docs/SET1.md
and docs/SET2.md, docs/SET3.md, docs/SET4.md, docs/SET5.md and docs/SET6.md. -/

private def examples : List (String × IO Unit) :=
  [("1.1", Cryptopals.HexToBase64.run),
   ("1.2", Cryptopals.FixedXor.run),
   ("1.3", Cryptopals.SingleByteXor.run),
   ("1.4", Cryptopals.DetectXor.run),
   ("1.5", Cryptopals.RepeatingXor.run),
   ("1.6", Cryptopals.BreakRepeatingXor.run),
   ("1.7", Cryptopals.ECB.run),
   ("1.8", Cryptopals.DetectECB.run),
   ("2.9", Cryptopals.PKCS7.run),
   ("2.10", Cryptopals.CBC.run),
   ("2.11", Cryptopals.ModeDetection.run),
   ("2.12", Cryptopals.SuffixAttack.run),
   ("2.13", Cryptopals.ProfileAttack.run),
   ("2.14", Cryptopals.PrefixAttack.run),
   ("2.15", Cryptopals.PaddingValidation.run),
   ("2.16", Cryptopals.BitflipAttack.run),
   ("3.17", Cryptopals.PaddingOracle.run),
   ("3.18", Cryptopals.CTR.run),
   ("3.19", Cryptopals.CTRSubstitution.run),
   ("3.20", Cryptopals.CTRStatistics.run),
   ("3.21", Cryptopals.MersenneTwister.run),
   ("3.22", Cryptopals.TimestampSeed.run),
   ("3.23", Cryptopals.MTClone.run),
   ("3.24", Cryptopals.MTStream.run),
   ("4.25", Cryptopals.CTREdit.run),
   ("4.26", Cryptopals.CTRBitflip.run),
   ("4.27", Cryptopals.IVKey.run),
   ("4.28", Cryptopals.SHA1.run),
   ("4.29", Cryptopals.SHA1Extension.run),
   ("4.30", Cryptopals.MD4.run),
   ("4.31", Cryptopals.HMACTiming.run),
   ("4.32", Cryptopals.NoisyTiming.run),
   ("5.33", Cryptopals.DiffieHellman.run),
   ("5.34", Cryptopals.PublicKeyMITM.run),
   ("5.35", Cryptopals.GeneratorMITM.run),
   ("5.36", Cryptopals.SRP.run),
   ("5.37", Cryptopals.ZeroKeySRP.run),
   ("5.38", Cryptopals.DictionarySRP.run),
   ("5.39", Cryptopals.RSA.run),
   ("5.40", Cryptopals.RSABroadcast.run),
   ("6.41", Cryptopals.RSABlinding.run),
   ("6.42", Cryptopals.SignatureForgery.run),
   ("6.43", Cryptopals.SmallNonceDSA.run),
   ("6.44", Cryptopals.RepeatedNonceDSA.run),
   ("6.45", Cryptopals.DSAParameterTampering.run),
   ("6.46", Cryptopals.RSAParity.run),
   ("6.47", Cryptopals.SimplePaddingOracle.run),
   ("6.48", Cryptopals.CompletePaddingOracle.run),
   ("7.49", Cryptopals.CBCMACForgery.run),
   ("7.50", Cryptopals.CBCMACJavaScript.run),
   ("7.51", Cryptopals.CompressionOracle.run),
   ("7.52", Cryptopals.Joux.run),
   ("7.53", Cryptopals.ExpandableMessage.run),
   ("7.54", Cryptopals.Herding.run),
   ("7.55", Cryptopals.MD4Collision.run),
   ("7.56", Cryptopals.RC4Bias.run),
   ("8.57", Cryptopals.SubgroupConfinement.run),
   ("8.58", Cryptopals.Kangaroo.run),
   ("8.59", Cryptopals.InvalidCurve.run),
   ("8.60", Cryptopals.MontgomeryTwist.run),
   ("8.61", Cryptopals.DuplicateSignature.run),
   ("8.62", Cryptopals.BiasedECDSA.run),
   ("8.63", Cryptopals.GCMNonceReuse.run),
   ("8.64", Cryptopals.TruncatedGCM.run),
   ("8.65", Cryptopals.GCMLengthExtension.run),
   ("8.66", Cryptopals.FaultOracle.run)]

private def usage : String :=
  "Usage: lake env lean --run Runner.lean [--set 1|2|3|4|5|6|7|8] [1.1 .. 8.66 | --all]"

private def selectSet (args : List String) :
    Except String (List (String × IO Unit) × List String) :=
  match args with
  | "--set" :: number :: rest =>
      if number == "1" || number == "2" || number == "3" || number == "4" || number == "5" || number == "6" || number == "7" || number == "8" then
        .ok (examples.filter (fun entry => entry.1.startsWith (number ++ ".")), rest)
      else .error usage
  | "--set" :: [] => .error usage
  | _ => .ok (examples, args)

-- video:main:start
def main (args : List String) : IO Unit := do
  let (selected, args) ←
    match selectSet args with
    | .ok result => pure result
    | .error message => throw (IO.userError message)
  match args with
  | ["--all"] =>
      for (episode, run) in selected do
        run
        IO.println s!"{episode}: model example passed"
  | [] | [_] =>
      let episode := args.headD (selected.head?.map Prod.fst |>.getD "1.1")
      match selected.find? (fun entry => entry.1 == episode) with
      | some (_, run) => run
      | none => throw (IO.userError s!"Unknown challenge: {episode}\n{usage}")
  | _ => throw (IO.userError usage)
-- video:main:end
