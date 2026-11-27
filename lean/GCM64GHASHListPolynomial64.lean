import GCM64SparsePacketPolynomial64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! A generic finite Horner-to-position polynomial theorem for the manual
GHASH recurrence, followed by the 17-edit sparse packet instance. It never
enumerates the concrete 2^17 blocks during proof checking. -/
namespace Cryptopals.GCM64GHASHListPolynomial64

open Cryptopals.TruncatedGCM
open Cryptopals.GCM64SparsePacketPolynomial64

variable {K : Type*} [CommRing K]

theorem ghash_acc_state (h state : K) (blocks : List K) :
    ghashAcc h state blocks =
      state * h ^ blocks.length + ghash h blocks := by
  induction blocks generalizing state with
  | nil => simp [ghash, ghashAcc]
  | cons block rest ih =>
      have tail := ih ((state + block) * h)
      have source : ghash h (block :: rest) =
          (block * h) * h ^ rest.length + ghash h rest := by
        calc
          ghash h (block :: rest) = ghashAcc h (block * h) rest := by
            simp [ghash, ghashAcc]
          _ = _ := ih (block * h)
      change ghashAcc h ((state + block) * h) rest =
        state * h ^ (block :: rest).length + ghash h (block :: rest)
      rw [tail, source]
      simp only [List.length_cons, pow_succ]
      ring

theorem ghash_cons (h block : K) (rest : List K) :
    ghash h (block :: rest) =
      block * h ^ (rest.length + 1) + ghash h rest := by
  calc
    ghash h (block :: rest) = ghashAcc h (block * h) rest := by
      simp [ghash, ghashAcc]
    _ = (block * h) * h ^ rest.length + ghash h rest :=
      ghash_acc_state h (block * h) rest
    _ = block * h ^ (rest.length + 1) + ghash h rest := by
      rw [pow_succ]
      ring

theorem ghash_ofFn (h : K) (n : Nat) (blocks : Fin n → K) :
    ghash h (List.ofFn blocks) =
      ∑ index : Fin n, blocks index * h ^ (n - index.val) := by
  induction n with
  | zero => simp [ghash, ghashAcc]
  | succ n ih =>
      rw [List.ofFn_succ, ghash_cons]
      rw [ih (fun index : Fin n => blocks index.succ)]
      rw [Fin.sum_univ_succ]
      simp only [List.length_ofFn, Fin.val_zero, Nat.sub_zero,
        Fin.val_succ, Nat.succ_sub_succ_eq_sub]

theorem sparse_ghash_eq_packet_polynomial
    (h : K) (delta : Fin 17 → K) :
    ghash h (List.ofFn (sparseDelta delta)) =
      packetPolynomial delta h := by
  exact ghash_ofFn h (messageBlocks + 1) (sparseDelta delta)

end Cryptopals.GCM64GHASHListPolynomial64
