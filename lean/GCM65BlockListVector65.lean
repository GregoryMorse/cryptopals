import Mathlib.Data.List.OfFn

set_option autoImplicit false

/-! Convert a list of exactly sized byte blocks to a fixed packet array
without changing the order or contents of any byte. -/
namespace Cryptopals.GCM65BlockListVector65

theorem ofFn_cast_get (block : List UInt8) (size : block.length = 16) :
    List.ofFn (fun index : Fin 16 => block.get (Fin.cast size.symm index)) = block := by
  simpa only [size, Fin.cast_eq_self] using List.ofFn_get block

theorem list_blocks_as_vector {count : Nat} (packet : List (List UInt8))
    (size : packet.length = count)
    (blockSize : ∀ block ∈ packet, block.length = 16) :
    ∃ source : Fin count → Fin 16 → UInt8,
      List.ofFn (fun block => List.ofFn (source block)) = packet := by
  let source : Fin count → Fin 16 → UInt8 := fun block index =>
    let position : Fin packet.length := Fin.cast size.symm block
    let bytes := packet.get position
    let byteSize : bytes.length = 16 :=
      blockSize bytes (List.get_mem packet position)
    bytes.get (Fin.cast byteSize.symm index)
  refine ⟨source, ?_⟩
  have inner (block : Fin count) :
      List.ofFn (source block) = packet.get (Fin.cast size.symm block) := by
    exact ofFn_cast_get _ (blockSize _ (List.get_mem packet _))
  calc
    List.ofFn (fun block => List.ofFn (source block)) =
        List.ofFn (fun block => packet.get (Fin.cast size.symm block)) := by
      exact congrArg List.ofFn (funext inner)
    _ = packet := by
      simpa only [size, Fin.cast_eq_self] using List.ofFn_get packet

end Cryptopals.GCM65BlockListVector65
