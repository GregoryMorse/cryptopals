import ConcreteFault66FullRunStage00
import ConcreteFault66FullRunStage01
import ConcreteFault66FullRunStage02
import ConcreteFault66FullRunStage03
import ConcreteFault66FullRunStage04
import ConcreteFault66FullRunStage05
import ConcreteFault66FullRunStage06
import ConcreteFault66FullRunStage07
import ConcreteFault66FullRunStage08
import ConcreteFault66FullRunStage09
import ConcreteFault66FullRunStage10
import ConcreteFault66FullRunStage11
import ConcreteFault66FullRunStage12
import ConcreteFault66FullRunStage13
import ConcreteFault66FullRunStage14
import ConcreteFault66FullRunStage15
import ConcreteFault66FullRunStage16
import ConcreteFault66FullRunStage17
import ConcreteFault66FullRunStage18
import ConcreteFault66FullRunStage19
import ConcreteFault66FullRunStage20
import ConcreteFault66FullRunStage21
import ConcreteFault66FullRunStage22
import ConcreteFault66FullRunStage23
import ConcreteFault66FullRunStage24
import ConcreteFault66FullRunStage25
import ConcreteFault66FullRunStage26
import ConcreteFault66FullRunStage27
import ConcreteFault66FullRunStage28
import ConcreteFault66FullRunStage29

/-! Complete no-fault certificates use the source-order bit sequence
of the official deterministic scalar. -/
namespace Cryptopals.ConcreteFault66FullRunBridge
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

theorem stage00_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage00.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage00_oracle_clear_secret :
    oracle fault stage00_point stage00_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage00_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage00.oracle_clear

theorem stage01_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage01.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage01_oracle_clear_secret :
    oracle fault stage01_point stage01_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage01_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage01.oracle_clear

theorem stage02_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage02.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage02_oracle_clear_secret :
    oracle fault stage02_point stage02_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage02_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage02.oracle_clear

theorem stage03_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage03.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage03_oracle_clear_secret :
    oracle fault stage03_point stage03_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage03_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage03.oracle_clear

theorem stage04_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage04.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage04_oracle_clear_secret :
    oracle fault stage04_point stage04_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage04_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage04.oracle_clear

theorem stage05_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage05.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage05_oracle_clear_secret :
    oracle fault stage05_point stage05_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage05_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage05.oracle_clear

theorem stage06_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage06.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage06_oracle_clear_secret :
    oracle fault stage06_point stage06_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage06_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage06.oracle_clear

theorem stage07_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage07.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage07_oracle_clear_secret :
    oracle fault stage07_point stage07_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage07_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage07.oracle_clear

theorem stage08_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage08.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage08_oracle_clear_secret :
    oracle fault stage08_point stage08_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage08_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage08.oracle_clear

theorem stage09_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage09.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage09_oracle_clear_secret :
    oracle fault stage09_point stage09_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage09_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage09.oracle_clear

theorem stage10_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage10.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage10_oracle_clear_secret :
    oracle fault stage10_point stage10_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage10_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage10.oracle_clear

theorem stage11_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage11.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage11_oracle_clear_secret :
    oracle fault stage11_point stage11_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage11_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage11.oracle_clear

theorem stage12_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage12.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage12_oracle_clear_secret :
    oracle fault stage12_point stage12_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage12_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage12.oracle_clear

theorem stage13_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage13.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage13_oracle_clear_secret :
    oracle fault stage13_point stage13_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage13_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage13.oracle_clear

theorem stage14_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage14.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage14_oracle_clear_secret :
    oracle fault stage14_point stage14_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage14_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage14.oracle_clear

theorem stage15_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage15.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage15_oracle_clear_secret :
    oracle fault stage15_point stage15_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage15_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage15.oracle_clear

theorem stage16_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage16.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage16_oracle_clear_secret :
    oracle fault stage16_point stage16_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage16_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage16.oracle_clear

theorem stage17_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage17.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage17_oracle_clear_secret :
    oracle fault stage17_point stage17_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage17_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage17.oracle_clear

theorem stage18_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage18.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage18_oracle_clear_secret :
    oracle fault stage18_point stage18_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage18_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage18.oracle_clear

theorem stage19_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage19.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage19_oracle_clear_secret :
    oracle fault stage19_point stage19_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage19_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage19.oracle_clear

theorem stage20_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage20.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage20_oracle_clear_secret :
    oracle fault stage20_point stage20_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage20_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage20.oracle_clear

theorem stage21_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage21.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage21_oracle_clear_secret :
    oracle fault stage21_point stage21_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage21_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage21.oracle_clear

theorem stage22_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage22.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage22_oracle_clear_secret :
    oracle fault stage22_point stage22_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage22_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage22.oracle_clear

theorem stage23_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage23.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage23_oracle_clear_secret :
    oracle fault stage23_point stage23_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage23_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage23.oracle_clear

theorem stage24_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage24.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage24_oracle_clear_secret :
    oracle fault stage24_point stage24_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage24_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage24.oracle_clear

theorem stage25_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage25.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage25_oracle_clear_secret :
    oracle fault stage25_point stage25_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage25_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage25.oracle_clear

theorem stage26_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage26.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage26_oracle_clear_secret :
    oracle fault stage26_point stage26_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage26_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage26.oracle_clear

theorem stage27_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage27.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage27_oracle_clear_secret :
    oracle fault stage27_point stage27_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage27_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage27.oracle_clear

theorem stage28_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage28.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage28_oracle_clear_secret :
    oracle fault stage28_point stage28_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage28_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage28.oracle_clear

theorem stage29_bits_eq_secret :
    Cryptopals.ConcreteFault66FullRunStage29.bits =
      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by
  decide

theorem stage29_oracle_clear_secret :
    oracle fault stage29_point stage29_point
      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by
  rw [← stage29_bits_eq_secret]
  exact Cryptopals.ConcreteFault66FullRunStage29.oracle_clear

end Cryptopals.ConcreteFault66FullRunBridge
