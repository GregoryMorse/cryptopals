import CurveAuxiliaryScalarPrices
import SEAUniformResolvePrices

set_option autoImplicit false
set_option Elab.async false

/-! Transport the actual resolver prices to larger generated count/maximum
envelopes. Field, root-derived bound, matching limit and point allowance
stay original inputs. Large affine budgets remain opaque during transport. -/
namespace Cryptopals.CurveAuxiliaryResolvePrices

attribute [local irreducible] SEAGroupArithmeticWork.scaleBudget

theorem setup_mono (p t b g T B G : Nat) (ht : t ≤ T) (hb : b ≤ B) (hg : g ≤ G) :
    SEAUniformGroupPrices.setupPrice p t b g ≤ SEAUniformGroupPrices.setupPrice p T B G := by
  have bits : SEAUniformGroupPrices.setupBits p t b g ≤ SEAUniformGroupPrices.setupBits p T B G := by
    unfold SEAUniformGroupPrices.setupBits
    omega
  have scalar := SEAUniformGroupPrices.scale_budget_mono p _ _ bits
  have arithmetic : 4*(2*SEAUniformGroupPrices.setupBits p t b g+1)^2 ≤ 4*(2*SEAUniformGroupPrices.setupBits p T B G+1)^2 := by gcongr
  unfold SEAUniformGroupPrices.setupPrice
  omega

theorem matching_preparation_mono (p n m t b N M T B limit : Nat)
    (hn : n ≤ N) (hm : m ≤ M) (ht : t ≤ T) (hb : b ≤ B) :
    SEAUniformMatchingPreparation.price p n m t b limit ≤ SEAUniformMatchingPreparation.price p N M T B limit := by
  have room := CurveAuxiliaryScalarPrices.width_mono n m N M hn hm
  have crt := CurveAuxiliaryScalarPrices.preparation_mono n m t b N M T B limit hn hm ht hb
  have setup := setup_mono p t b _ T B _ ht hb room
  have table := SEAUniformGroupPrices.table_budget p _ _ limit limit room (Nat.le_refl _)
  unfold SEAUniformMatchingPreparation.price
  omega

theorem candidate_mono (n m b N M B bound : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformMatchingScan.candidatePrice n m b bound ≤ SEAUniformMatchingScan.candidatePrice N M B bound := by
  have restriction := CurveAuxiliaryScalarPrices.restriction_mono n m bound.size N M bound.size hn hm (Nat.le_refl _)
  unfold SEAUniformMatchingScan.candidatePrice SEAMatchCandidateWork.arithmeticBudget SEAMatchCandidateWork.rangeBudget
  dsimp only
  gcongr

theorem bucket_mono (n m b N M B bound limit : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformMatchingScan.bucketPrice n m b bound limit ≤ SEAUniformMatchingScan.bucketPrice N M B bound limit := by
  have candidate := candidate_mono n m b N M B bound hn hm hb
  unfold SEAUniformMatchingScan.bucketPrice
  gcongr

theorem suffix_mono (p n m b N M B bound limit : Nat) (hn : n ≤ N) (hm : m ≤ M) (hb : b ≤ B) :
    SEAUniformMatchingScan.suffixPrice p n m b bound limit ≤ SEAUniformMatchingScan.suffixPrice p N M B bound limit := by
  have bucket := bucket_mono n m b N M B bound limit hn hm hb
  have lookup := SEAUniformGroupPrices.right_budget_mono p b B limit hb
  unfold SEAUniformMatchingScan.suffixPrice
  gcongr

theorem matching_scan_mono (p n m N M bound limit : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformMatchingScan.price p n m bound limit ≤ SEAUniformMatchingScan.price p N M bound limit := by
  have room := CurveAuxiliaryScalarPrices.width_mono n m N M hn hm
  have preparation := matching_preparation_mono p n m _ _ N M _ _ limit hn hm room room
  have suffix := suffix_mono p n m _ N M _ bound limit hn hm room
  unfold SEAUniformMatchingScan.price
  dsimp only
  omega

theorem resolved_matching_mono (p n m N M bound limit points : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformResolvedMatching.price p n m bound limit points ≤ SEAUniformResolvedMatching.price p N M bound limit points := by
  have scan := matching_scan_mono p n m N M bound limit hn hm
  unfold SEAUniformResolvedMatching.price
  omega

theorem singleton_unit_mono (m b c M B C : Nat) (hm : m ≤ M) (hb : b ≤ B) (hc : c ≤ C) :
    SEAUniformSingletonPrices.unitPrice m b c ≤ SEAUniformSingletonPrices.unitPrice M B C := by
  have maximumBits := Nat.size_le_size hm
  have control : SEAUniformSingletonPrices.controlPrice m ≤ SEAUniformSingletonPrices.controlPrice M := by
    unfold SEAUniformSingletonPrices.controlPrice
    gcongr
  have step := CurveAuxiliaryScalarPrices.step_mono m.size (b+2*m.size+2) M.size (B+2*M.size+2) maximumBits (by omega)
  unfold SEAUniformSingletonPrices.unitPrice
  omega

theorem singleton_mono (n m N M : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformSingletonPrices.singletonPrice n m ≤ SEAUniformSingletonPrices.singletonPrice N M := by
  have room := CurveAuxiliaryScalarPrices.width_mono n m N M hn hm
  have unit := singleton_unit_mono m (1+n*m.size) n M (1+N*M.size) N hm room hn
  unfold SEAUniformSingletonPrices.singletonPrice
  gcongr

theorem guards_mono (a b A B bound points : Nat) (ha : a ≤ A) (hb : b ≤ B) :
    SEAUniformSingletonPrices.guardsPrice a b bound points ≤ SEAUniformSingletonPrices.guardsPrice A B bound points := by
  unfold SEAUniformSingletonPrices.guardsPrice
  dsimp only
  gcongr

theorem center_mono (a b A B bound : Nat) (ha : a ≤ A) (hb : b ≤ B) :
    SEAUniformSingletonPrices.centerPrice a b bound ≤ SEAUniformSingletonPrices.centerPrice A B bound := by
  unfold SEAUniformSingletonPrices.centerPrice
  dsimp only
  gcongr

theorem resolve_mono (p n m N M bound limit points : Nat) (hn : n ≤ N) (hm : m ≤ M) :
    SEAUniformResolvePrices.price p n m bound limit points ≤ SEAUniformResolvePrices.price p N M bound limit points := by
  have room := CurveAuxiliaryScalarPrices.width_mono n m N M hn hm
  have singleton := singleton_mono n m N M hn hm
  have product := CurveAuxiliaryScalarPrices.product_mono n m _ N M _ hn hm room
  have guards := guards_mono _ _ _ _ bound points room room
  have centered := center_mono _ _ _ _ bound room room
  have matching := resolved_matching_mono p n m N M bound limit points hn hm
  unfold SEAUniformResolvePrices.price
  dsimp only
  omega

end Cryptopals.CurveAuxiliaryResolvePrices
