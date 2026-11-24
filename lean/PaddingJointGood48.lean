import PaddingJointSource48

set_option autoImplicit false

namespace Cryptopals.PaddingJointGood48
open Cryptopals.PaddingJointSource48

theorem good_pair_components {α β : Type*} [Fintype α] [Fintype β]
    (badFirst : Finset α) (badSecond : α → Finset β)
    (a : α) (b : β) (good : (a, b) ∉ badPairs badFirst badSecond) :
    a ∉ badFirst ∧ b ∉ badSecond a := by
  simpa only [badPairs, Finset.mem_filter, Finset.mem_univ, true_and,
    not_or] using good

end Cryptopals.PaddingJointGood48
