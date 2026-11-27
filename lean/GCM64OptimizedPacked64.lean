import GCM64OptimizedController
import GCM64PackedBoolean64

set_option autoImplicit false

/-! The variable-window controller uses the same fully computable packed
observation as the fixed-window controller. This joins the controller's
adaptive row selection to the proved observation law on every 128-bit word. -/
namespace Cryptopals.GCM64OptimizedPacked64

open GCM64PackedBoolean64

theorem optimized_packed_recover_exact (actual : GF128Bit.Word) :
    (GCM64OptimizedController.recover (packedObservation actual)).answer = some actual :=
  GCM64OptimizedController.recover_correct actual (packedObservation actual)
    (packed_correct actual)

theorem optimized_packed_resources (actual : GF128Bit.Word) :
    (GCM64OptimizedController.recover (packedObservation actual)).queries ≤ 16646018 ∧
      (GCM64OptimizedController.recover (packedObservation actual)).rounds ≤ 127 :=
  ⟨GCM64OptimizedController.recover_query_cap (packedObservation actual),
    GCM64OptimizedController.recover_round_cap (packedObservation actual)⟩

theorem optimized_packed_bad_event_empty :
    {actual : GF128Bit.Word |
      (GCM64OptimizedController.recover (packedObservation actual)).answer ≠ some actual} = ∅ :=
  GCM64OptimizedController.whole_bad_event_empty packedObservation packed_correct

end Cryptopals.GCM64OptimizedPacked64
