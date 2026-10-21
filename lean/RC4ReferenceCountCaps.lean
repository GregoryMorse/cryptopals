import RC4ReferenceCounts

set_option maxRecDepth 4096

/-! Exact minima and mode counts in the published empirical z16/z32
    distributions. They are arithmetic properties of the reference table. -/
namespace Cryptopals.RC4ReferenceCountCaps

theorem z16_min_count :
    ∀ value : Fin 256,
      137266888856 ≤ RC4ReferenceCounts.z16Count value := by decide

theorem z32_min_count :
    ∀ value : Fin 256,
      137301272674 ≤ RC4ReferenceCounts.z32Count value := by decide

theorem z16_max_count :
    ∀ value : Fin 256,
      RC4ReferenceCounts.z16Count value ≤ 142334119071 := by decide

theorem z32_max_count :
    ∀ value : Fin 256,
      RC4ReferenceCounts.z32Count value ≤ 140732139806 := by decide

theorem z16_mode_count :
    RC4ReferenceCounts.z16Count 240 = 142334119071 := by decide

theorem z32_mode_count :
    RC4ReferenceCounts.z32Count 224 = 140732139806 := by decide

end Cryptopals.RC4ReferenceCountCaps
