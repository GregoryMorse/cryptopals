import GeneratedRSA61SelectedGcd

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.GeneratedRSA61PrimeSeparation

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission

theorem admitted_width (base : List Nat) (pair : Nat × Nat)
    (witness : Nat) (accepted : admitted base pair witness = true) :
    2 ^ 127 ≤ candidate base pair := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨width, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩
  exact width.1

theorem selected_primes_distinct (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ) :
    candidate baseP pairP ≠ candidate baseQ pairQ := by
  intro equal
  have gcd := GeneratedRSA61SelectedGcd.selected_predecessor_gcd_two
    pairP pairQ foundP foundQ
  rw [equal, Nat.gcd_self] at gcd
  have large := admitted_width baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  norm_num at large
  omega

end Cryptopals.GeneratedRSA61PrimeSeparation
