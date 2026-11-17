import CurveTrialBlocks59

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536
set_option maxHeartbeats 0

namespace Cryptopals.CurveTrialCertificates59
open CurveTrialBlocks59

def state_210_0 : State := ⟨2,233970423115425145550826547352470124412,[],false⟩

def state_210_1 : State := ⟨1025,27932351126272711699168578884063,[2,3,11,23,31,89],false⟩
theorem block_210_0 : steps 65535 512 state_210_0 = state_210_1 := by
  decide +kernel

def state_210_2 : State := ⟨2049,27932351126272711699168578884063,[2,3,11,23,31,89],false⟩
theorem block_210_1 : steps 65535 512 state_210_1 = state_210_2 := by
  decide +kernel

def state_210_3 : State := ⟨3073,27932351126272711699168578884063,[2,3,11,23,31,89],false⟩
theorem block_210_2 : steps 65535 512 state_210_2 = state_210_3 := by
  decide +kernel

def state_210_4 : State := ⟨4097,27932351126272711699168578884063,[2,3,11,23,31,89],false⟩
theorem block_210_3 : steps 65535 512 state_210_3 = state_210_4 := by
  decide +kernel

def state_210_5 : State := ⟨5121,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_4 : steps 65535 512 state_210_4 = state_210_5 := by
  decide +kernel

def state_210_6 : State := ⟨6145,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_5 : steps 65535 512 state_210_5 = state_210_6 := by
  decide +kernel

def state_210_7 : State := ⟨7169,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_6 : steps 65535 512 state_210_6 = state_210_7 := by
  decide +kernel

def state_210_8 : State := ⟨8193,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_7 : steps 65535 512 state_210_7 = state_210_8 := by
  decide +kernel

def state_210_9 : State := ⟨9217,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_8 : steps 65535 512 state_210_8 = state_210_9 := by
  decide +kernel

def state_210_10 : State := ⟨10241,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_9 : steps 65535 512 state_210_9 = state_210_10 := by
  decide +kernel

def state_210_11 : State := ⟨11265,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_10 : steps 65535 512 state_210_10 = state_210_11 := by
  decide +kernel

def state_210_12 : State := ⟨12289,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_11 : steps 65535 512 state_210_11 = state_210_12 := by
  decide +kernel

def state_210_13 : State := ⟨13313,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_12 : steps 65535 512 state_210_12 = state_210_13 := by
  decide +kernel

def state_210_14 : State := ⟨14337,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_13 : steps 65535 512 state_210_13 = state_210_14 := by
  decide +kernel

def state_210_15 : State := ⟨15361,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_14 : steps 65535 512 state_210_14 = state_210_15 := by
  decide +kernel

def state_210_16 : State := ⟨16385,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_15 : steps 65535 512 state_210_15 = state_210_16 := by
  decide +kernel

def state_210_17 : State := ⟨17409,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_16 : steps 65535 512 state_210_16 = state_210_17 := by
  decide +kernel

def state_210_18 : State := ⟨18433,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_17 : steps 65535 512 state_210_17 = state_210_18 := by
  decide +kernel

def state_210_19 : State := ⟨19457,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_18 : steps 65535 512 state_210_18 = state_210_19 := by
  decide +kernel

def state_210_20 : State := ⟨20481,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_19 : steps 65535 512 state_210_19 = state_210_20 := by
  decide +kernel

def state_210_21 : State := ⟨21505,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_20 : steps 65535 512 state_210_20 = state_210_21 := by
  decide +kernel

def state_210_22 : State := ⟨22529,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_21 : steps 65535 512 state_210_21 = state_210_22 := by
  decide +kernel

def state_210_23 : State := ⟨23553,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_22 : steps 65535 512 state_210_22 = state_210_23 := by
  decide +kernel

def state_210_24 : State := ⟨24577,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_23 : steps 65535 512 state_210_23 = state_210_24 := by
  decide +kernel

def state_210_25 : State := ⟨25601,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_24 : steps 65535 512 state_210_24 = state_210_25 := by
  decide +kernel

def state_210_26 : State := ⟨26625,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_25 : steps 65535 512 state_210_25 = state_210_26 := by
  decide +kernel

def state_210_27 : State := ⟨27649,5587587742803102960425800937,[2,3,11,23,31,89,4999],false⟩
theorem block_210_26 : steps 65535 512 state_210_26 = state_210_27 := by
  decide +kernel

def state_210_28 : State := ⟨28673,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_27 : steps 65535 512 state_210_27 = state_210_28 := by
  decide +kernel

def state_210_29 : State := ⟨29697,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_28 : steps 65535 512 state_210_28 = state_210_29 := by
  decide +kernel

def state_210_30 : State := ⟨30721,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_29 : steps 65535 512 state_210_29 = state_210_30 := by
  decide +kernel

def state_210_31 : State := ⟨31745,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_30 : steps 65535 512 state_210_30 = state_210_31 := by
  decide +kernel

def state_210_32 : State := ⟨32769,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_31 : steps 65535 512 state_210_31 = state_210_32 := by
  decide +kernel

def state_210_33 : State := ⟨33793,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_32 : steps 65535 512 state_210_32 = state_210_33 := by
  decide +kernel

def state_210_34 : State := ⟨34817,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_33 : steps 65535 512 state_210_33 = state_210_34 := by
  decide +kernel

def state_210_35 : State := ⟨35841,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_34 : steps 65535 512 state_210_34 = state_210_35 := by
  decide +kernel

def state_210_36 : State := ⟨36865,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_35 : steps 65535 512 state_210_35 = state_210_36 := by
  decide +kernel

def state_210_37 : State := ⟨37889,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_36 : steps 65535 512 state_210_36 = state_210_37 := by
  decide +kernel

def state_210_38 : State := ⟨38913,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_37 : steps 65535 512 state_210_37 = state_210_38 := by
  decide +kernel

def state_210_39 : State := ⟨39937,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_38 : steps 65535 512 state_210_38 = state_210_39 := by
  decide +kernel

def state_210_40 : State := ⟨40961,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_39 : steps 65535 512 state_210_39 = state_210_40 := by
  decide +kernel

def state_210_41 : State := ⟨41985,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_40 : steps 65535 512 state_210_40 = state_210_41 := by
  decide +kernel

def state_210_42 : State := ⟨43009,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_41 : steps 65535 512 state_210_41 = state_210_42 := by
  decide +kernel

def state_210_43 : State := ⟨44033,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_42 : steps 65535 512 state_210_42 = state_210_43 := by
  decide +kernel

def state_210_44 : State := ⟨45057,196669872331248564303467,[2,3,11,23,31,89,4999,28411],false⟩
theorem block_210_43 : steps 65535 512 state_210_43 = state_210_44 := by
  decide +kernel

def state_210_45 : State := ⟨46081,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_44 : steps 65535 512 state_210_44 = state_210_45 := by
  decide +kernel

def state_210_46 : State := ⟨47105,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_45 : steps 65535 512 state_210_45 = state_210_46 := by
  decide +kernel

def state_210_47 : State := ⟨48129,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_46 : steps 65535 512 state_210_46 = state_210_47 := by
  decide +kernel

def state_210_48 : State := ⟨49153,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_47 : steps 65535 512 state_210_47 = state_210_48 := by
  decide +kernel

def state_210_49 : State := ⟨50177,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_48 : steps 65535 512 state_210_48 = state_210_49 := by
  decide +kernel

def state_210_50 : State := ⟨51201,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_49 : steps 65535 512 state_210_49 = state_210_50 := by
  decide +kernel

def state_210_51 : State := ⟨52225,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_50 : steps 65535 512 state_210_50 = state_210_51 := by
  decide +kernel

def state_210_52 : State := ⟨53249,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_51 : steps 65535 512 state_210_51 = state_210_52 := by
  decide +kernel

def state_210_53 : State := ⟨54273,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_52 : steps 65535 512 state_210_52 = state_210_53 := by
  decide +kernel

def state_210_54 : State := ⟨55297,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_53 : steps 65535 512 state_210_53 = state_210_54 := by
  decide +kernel

def state_210_55 : State := ⟨56321,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_54 : steps 65535 512 state_210_54 = state_210_55 := by
  decide +kernel

def state_210_56 : State := ⟨57345,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_55 : steps 65535 512 state_210_55 = state_210_56 := by
  decide +kernel

def state_210_57 : State := ⟨58369,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_56 : steps 65535 512 state_210_56 = state_210_57 := by
  decide +kernel

def state_210_58 : State := ⟨59393,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_57 : steps 65535 512 state_210_57 = state_210_58 := by
  decide +kernel

def state_210_59 : State := ⟨60417,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_58 : steps 65535 512 state_210_58 = state_210_59 := by
  decide +kernel

def state_210_60 : State := ⟨61441,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_59 : steps 65535 512 state_210_59 = state_210_60 := by
  decide +kernel

def state_210_61 : State := ⟨62465,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_60 : steps 65535 512 state_210_60 = state_210_61 := by
  decide +kernel

def state_210_62 : State := ⟨63489,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_61 : steps 65535 512 state_210_61 = state_210_62 := by
  decide +kernel

def state_210_63 : State := ⟨64513,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_62 : steps 65535 512 state_210_62 = state_210_63 := by
  decide +kernel

def state_210_64 : State := ⟨65537,4335659979525331547,[2,3,11,23,31,89,4999,28411,45361],false⟩
theorem block_210_63 : steps 65535 512 state_210_63 = state_210_64 := by
  decide +kernel

theorem initial_210 : finish 65535 32768 state_210_0 =
    SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145550826547352470124412 := initial 65535 32768 2 233970423115425145550826547352470124412

theorem continuation_210 : finish 65535 32768 state_210_0 = [2,3,11,23,31,89,4999,28411,45361] := by
  rw [finish_steps 65535 32256 512 state_210_0, block_210_0]
  rw [finish_steps 65535 31744 512 state_210_1, block_210_1]
  rw [finish_steps 65535 31232 512 state_210_2, block_210_2]
  rw [finish_steps 65535 30720 512 state_210_3, block_210_3]
  rw [finish_steps 65535 30208 512 state_210_4, block_210_4]
  rw [finish_steps 65535 29696 512 state_210_5, block_210_5]
  rw [finish_steps 65535 29184 512 state_210_6, block_210_6]
  rw [finish_steps 65535 28672 512 state_210_7, block_210_7]
  rw [finish_steps 65535 28160 512 state_210_8, block_210_8]
  rw [finish_steps 65535 27648 512 state_210_9, block_210_9]
  rw [finish_steps 65535 27136 512 state_210_10, block_210_10]
  rw [finish_steps 65535 26624 512 state_210_11, block_210_11]
  rw [finish_steps 65535 26112 512 state_210_12, block_210_12]
  rw [finish_steps 65535 25600 512 state_210_13, block_210_13]
  rw [finish_steps 65535 25088 512 state_210_14, block_210_14]
  rw [finish_steps 65535 24576 512 state_210_15, block_210_15]
  rw [finish_steps 65535 24064 512 state_210_16, block_210_16]
  rw [finish_steps 65535 23552 512 state_210_17, block_210_17]
  rw [finish_steps 65535 23040 512 state_210_18, block_210_18]
  rw [finish_steps 65535 22528 512 state_210_19, block_210_19]
  rw [finish_steps 65535 22016 512 state_210_20, block_210_20]
  rw [finish_steps 65535 21504 512 state_210_21, block_210_21]
  rw [finish_steps 65535 20992 512 state_210_22, block_210_22]
  rw [finish_steps 65535 20480 512 state_210_23, block_210_23]
  rw [finish_steps 65535 19968 512 state_210_24, block_210_24]
  rw [finish_steps 65535 19456 512 state_210_25, block_210_25]
  rw [finish_steps 65535 18944 512 state_210_26, block_210_26]
  rw [finish_steps 65535 18432 512 state_210_27, block_210_27]
  rw [finish_steps 65535 17920 512 state_210_28, block_210_28]
  rw [finish_steps 65535 17408 512 state_210_29, block_210_29]
  rw [finish_steps 65535 16896 512 state_210_30, block_210_30]
  rw [finish_steps 65535 16384 512 state_210_31, block_210_31]
  rw [finish_steps 65535 15872 512 state_210_32, block_210_32]
  rw [finish_steps 65535 15360 512 state_210_33, block_210_33]
  rw [finish_steps 65535 14848 512 state_210_34, block_210_34]
  rw [finish_steps 65535 14336 512 state_210_35, block_210_35]
  rw [finish_steps 65535 13824 512 state_210_36, block_210_36]
  rw [finish_steps 65535 13312 512 state_210_37, block_210_37]
  rw [finish_steps 65535 12800 512 state_210_38, block_210_38]
  rw [finish_steps 65535 12288 512 state_210_39, block_210_39]
  rw [finish_steps 65535 11776 512 state_210_40, block_210_40]
  rw [finish_steps 65535 11264 512 state_210_41, block_210_41]
  rw [finish_steps 65535 10752 512 state_210_42, block_210_42]
  rw [finish_steps 65535 10240 512 state_210_43, block_210_43]
  rw [finish_steps 65535 9728 512 state_210_44, block_210_44]
  rw [finish_steps 65535 9216 512 state_210_45, block_210_45]
  rw [finish_steps 65535 8704 512 state_210_46, block_210_46]
  rw [finish_steps 65535 8192 512 state_210_47, block_210_47]
  rw [finish_steps 65535 7680 512 state_210_48, block_210_48]
  rw [finish_steps 65535 7168 512 state_210_49, block_210_49]
  rw [finish_steps 65535 6656 512 state_210_50, block_210_50]
  rw [finish_steps 65535 6144 512 state_210_51, block_210_51]
  rw [finish_steps 65535 5632 512 state_210_52, block_210_52]
  rw [finish_steps 65535 5120 512 state_210_53, block_210_53]
  rw [finish_steps 65535 4608 512 state_210_54, block_210_54]
  rw [finish_steps 65535 4096 512 state_210_55, block_210_55]
  rw [finish_steps 65535 3584 512 state_210_56, block_210_56]
  rw [finish_steps 65535 3072 512 state_210_57, block_210_57]
  rw [finish_steps 65535 2560 512 state_210_58, block_210_58]
  rw [finish_steps 65535 2048 512 state_210_59, block_210_59]
  rw [finish_steps 65535 1536 512 state_210_60, block_210_60]
  rw [finish_steps 65535 1024 512 state_210_61, block_210_61]
  rw [finish_steps 65535 512 512 state_210_62, block_210_62]
  rw [finish_steps 65535 0 512 state_210_63, block_210_63]
  decide +kernel

theorem trial_210 : SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145550826547352470124412 = [2,3,11,23,31,89,4999,28411,45361] :=
  initial_210.symm.trans continuation_210

def state_504_0 : State := ⟨2,233970423115425145544350131142039591210,[],false⟩

def state_504_1 : State := ⟨1025,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_0 : steps 65535 512 state_504_0 = state_504_1 := by
  decide +kernel

def state_504_2 : State := ⟨2049,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_1 : steps 65535 512 state_504_1 = state_504_2 := by
  decide +kernel

def state_504_3 : State := ⟨3073,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_2 : steps 65535 512 state_504_2 = state_504_3 := by
  decide +kernel

def state_504_4 : State := ⟨4097,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_3 : steps 65535 512 state_504_3 = state_504_4 := by
  decide +kernel

def state_504_5 : State := ⟨5121,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_4 : steps 65535 512 state_504_4 = state_504_5 := by
  decide +kernel

def state_504_6 : State := ⟨6145,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_5 : steps 65535 512 state_504_5 = state_504_6 := by
  decide +kernel

def state_504_7 : State := ⟨7169,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_6 : steps 65535 512 state_504_6 = state_504_7 := by
  decide +kernel

def state_504_8 : State := ⟨8193,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_7 : steps 65535 512 state_504_7 = state_504_8 := by
  decide +kernel

def state_504_9 : State := ⟨9217,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_8 : steps 65535 512 state_504_8 = state_504_9 := by
  decide +kernel

def state_504_10 : State := ⟨10241,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_9 : steps 65535 512 state_504_9 = state_504_10 := by
  decide +kernel

def state_504_11 : State := ⟨11265,4981273645208114659236749651735993,[2,5,7,11,61],false⟩
theorem block_504_10 : steps 65535 512 state_504_10 = state_504_11 := by
  decide +kernel

def state_504_12 : State := ⟨12289,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_11 : steps 65535 512 state_504_11 = state_504_12 := by
  decide +kernel

def state_504_13 : State := ⟨13313,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_12 : steps 65535 512 state_504_12 = state_504_13 := by
  decide +kernel

def state_504_14 : State := ⟨14337,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_13 : steps 65535 512 state_504_13 = state_504_14 := by
  decide +kernel

def state_504_15 : State := ⟨15361,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_14 : steps 65535 512 state_504_14 = state_504_15 := by
  decide +kernel

def state_504_16 : State := ⟨16385,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_15 : steps 65535 512 state_504_15 = state_504_16 := by
  decide +kernel

def state_504_17 : State := ⟨17409,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_16 : steps 65535 512 state_504_16 = state_504_17 := by
  decide +kernel

def state_504_18 : State := ⟨18433,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_17 : steps 65535 512 state_504_17 = state_504_18 := by
  decide +kernel

def state_504_19 : State := ⟨19457,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_18 : steps 65535 512 state_504_18 = state_504_19 := by
  decide +kernel

def state_504_20 : State := ⟨20481,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_19 : steps 65535 512 state_504_19 = state_504_20 := by
  decide +kernel

def state_504_21 : State := ⟨21505,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_20 : steps 65535 512 state_504_20 = state_504_21 := by
  decide +kernel

def state_504_22 : State := ⟨22529,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_21 : steps 65535 512 state_504_21 = state_504_22 := by
  decide +kernel

def state_504_23 : State := ⟨23553,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_22 : steps 65535 512 state_504_22 = state_504_23 := by
  decide +kernel

def state_504_24 : State := ⟨24577,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_23 : steps 65535 512 state_504_23 = state_504_24 := by
  decide +kernel

def state_504_25 : State := ⟨25601,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_24 : steps 65535 512 state_504_24 = state_504_25 := by
  decide +kernel

def state_504_26 : State := ⟨26625,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_25 : steps 65535 512 state_504_25 = state_504_26 := by
  decide +kernel

def state_504_27 : State := ⟨27649,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_26 : steps 65535 512 state_504_26 = state_504_27 := by
  decide +kernel

def state_504_28 : State := ⟨28673,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_27 : steps 65535 512 state_504_27 = state_504_28 := by
  decide +kernel

def state_504_29 : State := ⟨29697,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_28 : steps 65535 512 state_504_28 = state_504_29 := by
  decide +kernel

def state_504_30 : State := ⟨30721,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_29 : steps 65535 512 state_504_29 = state_504_30 := by
  decide +kernel

def state_504_31 : State := ⟨31745,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_30 : steps 65535 512 state_504_30 = state_504_31 := by
  decide +kernel

def state_504_32 : State := ⟨32769,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_31 : steps 65535 512 state_504_31 = state_504_32 := by
  decide +kernel

def state_504_33 : State := ⟨33793,409745302723378683823044307949,[2,5,7,11,61,12157],false⟩
theorem block_504_32 : steps 65535 512 state_504_32 = state_504_33 := by
  decide +kernel

def state_504_34 : State := ⟨34817,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_33 : steps 65535 512 state_504_33 = state_504_34 := by
  decide +kernel

def state_504_35 : State := ⟨35841,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_34 : steps 65535 512 state_504_34 = state_504_35 := by
  decide +kernel

def state_504_36 : State := ⟨36865,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_35 : steps 65535 512 state_504_35 = state_504_36 := by
  decide +kernel

def state_504_37 : State := ⟨37889,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_36 : steps 65535 512 state_504_36 = state_504_37 := by
  decide +kernel

def state_504_38 : State := ⟨38913,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_37 : steps 65535 512 state_504_37 = state_504_38 := by
  decide +kernel

def state_504_39 : State := ⟨39937,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_38 : steps 65535 512 state_504_38 = state_504_39 := by
  decide +kernel

def state_504_40 : State := ⟨40961,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_39 : steps 65535 512 state_504_39 = state_504_40 := by
  decide +kernel

def state_504_41 : State := ⟨41985,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_40 : steps 65535 512 state_504_40 = state_504_41 := by
  decide +kernel

def state_504_42 : State := ⟨43009,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_41 : steps 65535 512 state_504_41 = state_504_42 := by
  decide +kernel

def state_504_43 : State := ⟨44033,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_42 : steps 65535 512 state_504_42 = state_504_43 := by
  decide +kernel

def state_504_44 : State := ⟨45057,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_43 : steps 65535 512 state_504_43 = state_504_44 := by
  decide +kernel

def state_504_45 : State := ⟨46081,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_44 : steps 65535 512 state_504_44 = state_504_45 := by
  decide +kernel

def state_504_46 : State := ⟨47105,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_45 : steps 65535 512 state_504_45 = state_504_46 := by
  decide +kernel

def state_504_47 : State := ⟨48129,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_46 : steps 65535 512 state_504_46 = state_504_47 := by
  decide +kernel

def state_504_48 : State := ⟨49153,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_47 : steps 65535 512 state_504_47 = state_504_48 := by
  decide +kernel

def state_504_49 : State := ⟨50177,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_48 : steps 65535 512 state_504_48 = state_504_49 := by
  decide +kernel

def state_504_50 : State := ⟨51201,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_49 : steps 65535 512 state_504_49 = state_504_50 := by
  decide +kernel

def state_504_51 : State := ⟨52225,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_50 : steps 65535 512 state_504_50 = state_504_51 := by
  decide +kernel

def state_504_52 : State := ⟨53249,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_51 : steps 65535 512 state_504_51 = state_504_52 := by
  decide +kernel

def state_504_53 : State := ⟨54273,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_52 : steps 65535 512 state_504_52 = state_504_53 := by
  decide +kernel

def state_504_54 : State := ⟨55297,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_53 : steps 65535 512 state_504_53 = state_504_54 := by
  decide +kernel

def state_504_55 : State := ⟨56321,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_54 : steps 65535 512 state_504_54 = state_504_55 := by
  decide +kernel

def state_504_56 : State := ⟨57345,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_55 : steps 65535 512 state_504_55 = state_504_56 := by
  decide +kernel

def state_504_57 : State := ⟨58369,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_56 : steps 65535 512 state_504_56 = state_504_57 := by
  decide +kernel

def state_504_58 : State := ⟨59393,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_57 : steps 65535 512 state_504_57 = state_504_58 := by
  decide +kernel

def state_504_59 : State := ⟨60417,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_58 : steps 65535 512 state_504_58 = state_504_59 := by
  decide +kernel

def state_504_60 : State := ⟨61441,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_59 : steps 65535 512 state_504_59 = state_504_60 := by
  decide +kernel

def state_504_61 : State := ⟨62465,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_60 : steps 65535 512 state_504_60 = state_504_61 := by
  decide +kernel

def state_504_62 : State := ⟨63489,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_61 : steps 65535 512 state_504_61 = state_504_62 := by
  decide +kernel

def state_504_63 : State := ⟨64513,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_62 : steps 65535 512 state_504_62 = state_504_63 := by
  decide +kernel

def state_504_64 : State := ⟨65537,11810604523200031240395593,[2,5,7,11,61,12157,34693],false⟩
theorem block_504_63 : steps 65535 512 state_504_63 = state_504_64 := by
  decide +kernel

theorem initial_504 : finish 65535 32768 state_504_0 =
    SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145544350131142039591210 := initial 65535 32768 2 233970423115425145544350131142039591210

theorem continuation_504 : finish 65535 32768 state_504_0 = [2,5,7,11,61,12157,34693] := by
  rw [finish_steps 65535 32256 512 state_504_0, block_504_0]
  rw [finish_steps 65535 31744 512 state_504_1, block_504_1]
  rw [finish_steps 65535 31232 512 state_504_2, block_504_2]
  rw [finish_steps 65535 30720 512 state_504_3, block_504_3]
  rw [finish_steps 65535 30208 512 state_504_4, block_504_4]
  rw [finish_steps 65535 29696 512 state_504_5, block_504_5]
  rw [finish_steps 65535 29184 512 state_504_6, block_504_6]
  rw [finish_steps 65535 28672 512 state_504_7, block_504_7]
  rw [finish_steps 65535 28160 512 state_504_8, block_504_8]
  rw [finish_steps 65535 27648 512 state_504_9, block_504_9]
  rw [finish_steps 65535 27136 512 state_504_10, block_504_10]
  rw [finish_steps 65535 26624 512 state_504_11, block_504_11]
  rw [finish_steps 65535 26112 512 state_504_12, block_504_12]
  rw [finish_steps 65535 25600 512 state_504_13, block_504_13]
  rw [finish_steps 65535 25088 512 state_504_14, block_504_14]
  rw [finish_steps 65535 24576 512 state_504_15, block_504_15]
  rw [finish_steps 65535 24064 512 state_504_16, block_504_16]
  rw [finish_steps 65535 23552 512 state_504_17, block_504_17]
  rw [finish_steps 65535 23040 512 state_504_18, block_504_18]
  rw [finish_steps 65535 22528 512 state_504_19, block_504_19]
  rw [finish_steps 65535 22016 512 state_504_20, block_504_20]
  rw [finish_steps 65535 21504 512 state_504_21, block_504_21]
  rw [finish_steps 65535 20992 512 state_504_22, block_504_22]
  rw [finish_steps 65535 20480 512 state_504_23, block_504_23]
  rw [finish_steps 65535 19968 512 state_504_24, block_504_24]
  rw [finish_steps 65535 19456 512 state_504_25, block_504_25]
  rw [finish_steps 65535 18944 512 state_504_26, block_504_26]
  rw [finish_steps 65535 18432 512 state_504_27, block_504_27]
  rw [finish_steps 65535 17920 512 state_504_28, block_504_28]
  rw [finish_steps 65535 17408 512 state_504_29, block_504_29]
  rw [finish_steps 65535 16896 512 state_504_30, block_504_30]
  rw [finish_steps 65535 16384 512 state_504_31, block_504_31]
  rw [finish_steps 65535 15872 512 state_504_32, block_504_32]
  rw [finish_steps 65535 15360 512 state_504_33, block_504_33]
  rw [finish_steps 65535 14848 512 state_504_34, block_504_34]
  rw [finish_steps 65535 14336 512 state_504_35, block_504_35]
  rw [finish_steps 65535 13824 512 state_504_36, block_504_36]
  rw [finish_steps 65535 13312 512 state_504_37, block_504_37]
  rw [finish_steps 65535 12800 512 state_504_38, block_504_38]
  rw [finish_steps 65535 12288 512 state_504_39, block_504_39]
  rw [finish_steps 65535 11776 512 state_504_40, block_504_40]
  rw [finish_steps 65535 11264 512 state_504_41, block_504_41]
  rw [finish_steps 65535 10752 512 state_504_42, block_504_42]
  rw [finish_steps 65535 10240 512 state_504_43, block_504_43]
  rw [finish_steps 65535 9728 512 state_504_44, block_504_44]
  rw [finish_steps 65535 9216 512 state_504_45, block_504_45]
  rw [finish_steps 65535 8704 512 state_504_46, block_504_46]
  rw [finish_steps 65535 8192 512 state_504_47, block_504_47]
  rw [finish_steps 65535 7680 512 state_504_48, block_504_48]
  rw [finish_steps 65535 7168 512 state_504_49, block_504_49]
  rw [finish_steps 65535 6656 512 state_504_50, block_504_50]
  rw [finish_steps 65535 6144 512 state_504_51, block_504_51]
  rw [finish_steps 65535 5632 512 state_504_52, block_504_52]
  rw [finish_steps 65535 5120 512 state_504_53, block_504_53]
  rw [finish_steps 65535 4608 512 state_504_54, block_504_54]
  rw [finish_steps 65535 4096 512 state_504_55, block_504_55]
  rw [finish_steps 65535 3584 512 state_504_56, block_504_56]
  rw [finish_steps 65535 3072 512 state_504_57, block_504_57]
  rw [finish_steps 65535 2560 512 state_504_58, block_504_58]
  rw [finish_steps 65535 2048 512 state_504_59, block_504_59]
  rw [finish_steps 65535 1536 512 state_504_60, block_504_60]
  rw [finish_steps 65535 1024 512 state_504_61, block_504_61]
  rw [finish_steps 65535 512 512 state_504_62, block_504_62]
  rw [finish_steps 65535 0 512 state_504_63, block_504_63]
  decide +kernel

theorem trial_504 : SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145544350131142039591210 = [2,5,7,11,61,12157,34693] :=
  initial_504.symm.trans continuation_504

def state_727_0 : State := ⟨2,233970423115425145545378039958152057148,[],false⟩

def state_727_1 : State := ⟨1025,241440362921807630508602569439,[2,7,23,37,67,607],false⟩
theorem block_727_0 : steps 65535 512 state_727_0 = state_727_1 := by
  decide +kernel

def state_727_2 : State := ⟨2049,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_1 : steps 65535 512 state_727_1 = state_727_2 := by
  decide +kernel

def state_727_3 : State := ⟨3073,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_2 : steps 65535 512 state_727_2 = state_727_3 := by
  decide +kernel

def state_727_4 : State := ⟨4097,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_3 : steps 65535 512 state_727_3 = state_727_4 := by
  decide +kernel

def state_727_5 : State := ⟨5121,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_4 : steps 65535 512 state_727_4 = state_727_5 := by
  decide +kernel

def state_727_6 : State := ⟨6145,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_5 : steps 65535 512 state_727_5 = state_727_6 := by
  decide +kernel

def state_727_7 : State := ⟨7169,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_6 : steps 65535 512 state_727_6 = state_727_7 := by
  decide +kernel

def state_727_8 : State := ⟨8193,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_7 : steps 65535 512 state_727_7 = state_727_8 := by
  decide +kernel

def state_727_9 : State := ⟨9217,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_8 : steps 65535 512 state_727_8 = state_727_9 := by
  decide +kernel

def state_727_10 : State := ⟨10241,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_9 : steps 65535 512 state_727_9 = state_727_10 := by
  decide +kernel

def state_727_11 : State := ⟨11265,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_10 : steps 65535 512 state_727_10 = state_727_11 := by
  decide +kernel

def state_727_12 : State := ⟨12289,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_11 : steps 65535 512 state_727_11 = state_727_12 := by
  decide +kernel

def state_727_13 : State := ⟨13313,122001193997881571757757741,[2,7,23,37,67,607,1979],false⟩
theorem block_727_12 : steps 65535 512 state_727_12 = state_727_13 := by
  decide +kernel

def state_727_14 : State := ⟨14337,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_13 : steps 65535 512 state_727_13 = state_727_14 := by
  decide +kernel

def state_727_15 : State := ⟨15361,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_14 : steps 65535 512 state_727_14 = state_727_15 := by
  decide +kernel

def state_727_16 : State := ⟨16385,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_15 : steps 65535 512 state_727_15 = state_727_16 := by
  decide +kernel

def state_727_17 : State := ⟨17409,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_16 : steps 65535 512 state_727_16 = state_727_17 := by
  decide +kernel

def state_727_18 : State := ⟨18433,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_17 : steps 65535 512 state_727_17 = state_727_18 := by
  decide +kernel

def state_727_19 : State := ⟨19457,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_18 : steps 65535 512 state_727_18 = state_727_19 := by
  decide +kernel

def state_727_20 : State := ⟨20481,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_19 : steps 65535 512 state_727_19 = state_727_20 := by
  decide +kernel

def state_727_21 : State := ⟨21505,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_20 : steps 65535 512 state_727_20 = state_727_21 := by
  decide +kernel

def state_727_22 : State := ⟨22529,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_21 : steps 65535 512 state_727_21 = state_727_22 := by
  decide +kernel

def state_727_23 : State := ⟨23553,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_22 : steps 65535 512 state_727_22 = state_727_23 := by
  decide +kernel

def state_727_24 : State := ⟨24577,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_23 : steps 65535 512 state_727_23 = state_727_24 := by
  decide +kernel

def state_727_25 : State := ⟨25601,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_24 : steps 65535 512 state_727_24 = state_727_25 := by
  decide +kernel

def state_727_26 : State := ⟨26625,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_25 : steps 65535 512 state_727_25 = state_727_26 := by
  decide +kernel

def state_727_27 : State := ⟨27649,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_26 : steps 65535 512 state_727_26 = state_727_27 := by
  decide +kernel

def state_727_28 : State := ⟨28673,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_27 : steps 65535 512 state_727_27 = state_727_28 := by
  decide +kernel

def state_727_29 : State := ⟨29697,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_28 : steps 65535 512 state_727_28 = state_727_29 := by
  decide +kernel

def state_727_30 : State := ⟨30721,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_29 : steps 65535 512 state_727_29 = state_727_30 := by
  decide +kernel

def state_727_31 : State := ⟨31745,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_30 : steps 65535 512 state_727_30 = state_727_31 := by
  decide +kernel

def state_727_32 : State := ⟨32769,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_31 : steps 65535 512 state_727_31 = state_727_32 := by
  decide +kernel

def state_727_33 : State := ⟨33793,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_32 : steps 65535 512 state_727_32 = state_727_33 := by
  decide +kernel

def state_727_34 : State := ⟨34817,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_33 : steps 65535 512 state_727_33 = state_727_34 := by
  decide +kernel

def state_727_35 : State := ⟨35841,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_34 : steps 65535 512 state_727_34 = state_727_35 := by
  decide +kernel

def state_727_36 : State := ⟨36865,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_35 : steps 65535 512 state_727_35 = state_727_36 := by
  decide +kernel

def state_727_37 : State := ⟨37889,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_36 : steps 65535 512 state_727_36 = state_727_37 := by
  decide +kernel

def state_727_38 : State := ⟨38913,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_37 : steps 65535 512 state_727_37 = state_727_38 := by
  decide +kernel

def state_727_39 : State := ⟨39937,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_38 : steps 65535 512 state_727_38 = state_727_39 := by
  decide +kernel

def state_727_40 : State := ⟨40961,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_39 : steps 65535 512 state_727_39 = state_727_40 := by
  decide +kernel

def state_727_41 : State := ⟨41985,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_40 : steps 65535 512 state_727_40 = state_727_41 := by
  decide +kernel

def state_727_42 : State := ⟨43009,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_41 : steps 65535 512 state_727_41 = state_727_42 := by
  decide +kernel

def state_727_43 : State := ⟨44033,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_42 : steps 65535 512 state_727_42 = state_727_43 := by
  decide +kernel

def state_727_44 : State := ⟨45057,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_43 : steps 65535 512 state_727_43 = state_727_44 := by
  decide +kernel

def state_727_45 : State := ⟨46081,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_44 : steps 65535 512 state_727_44 = state_727_45 := by
  decide +kernel

def state_727_46 : State := ⟨47105,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_45 : steps 65535 512 state_727_45 = state_727_46 := by
  decide +kernel

def state_727_47 : State := ⟨48129,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_46 : steps 65535 512 state_727_46 = state_727_47 := by
  decide +kernel

def state_727_48 : State := ⟨49153,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_47 : steps 65535 512 state_727_47 = state_727_48 := by
  decide +kernel

def state_727_49 : State := ⟨50177,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_48 : steps 65535 512 state_727_48 = state_727_49 := by
  decide +kernel

def state_727_50 : State := ⟨51201,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_49 : steps 65535 512 state_727_49 = state_727_50 := by
  decide +kernel

def state_727_51 : State := ⟨52225,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_50 : steps 65535 512 state_727_50 = state_727_51 := by
  decide +kernel

def state_727_52 : State := ⟨53249,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_51 : steps 65535 512 state_727_51 = state_727_52 := by
  decide +kernel

def state_727_53 : State := ⟨54273,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_52 : steps 65535 512 state_727_52 = state_727_53 := by
  decide +kernel

def state_727_54 : State := ⟨55297,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_53 : steps 65535 512 state_727_53 = state_727_54 := by
  decide +kernel

def state_727_55 : State := ⟨56321,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_54 : steps 65535 512 state_727_54 = state_727_55 := by
  decide +kernel

def state_727_56 : State := ⟨57345,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_55 : steps 65535 512 state_727_55 = state_727_56 := by
  decide +kernel

def state_727_57 : State := ⟨58369,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_56 : steps 65535 512 state_727_56 = state_727_57 := by
  decide +kernel

def state_727_58 : State := ⟨59393,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_57 : steps 65535 512 state_727_57 = state_727_58 := by
  decide +kernel

def state_727_59 : State := ⟨60417,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_58 : steps 65535 512 state_727_58 = state_727_59 := by
  decide +kernel

def state_727_60 : State := ⟨61441,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_59 : steps 65535 512 state_727_59 = state_727_60 := by
  decide +kernel

def state_727_61 : State := ⟨62465,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_60 : steps 65535 512 state_727_60 = state_727_61 := by
  decide +kernel

def state_727_62 : State := ⟨63489,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_61 : steps 65535 512 state_727_61 = state_727_62 := by
  decide +kernel

def state_727_63 : State := ⟨64513,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_62 : steps 65535 512 state_727_62 = state_727_63 := by
  decide +kernel

def state_727_64 : State := ⟨65537,663413139201923717,[2,7,23,37,67,607,1979,13327,13799],false⟩
theorem block_727_63 : steps 65535 512 state_727_63 = state_727_64 := by
  decide +kernel

theorem initial_727 : finish 65535 32768 state_727_0 =
    SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145545378039958152057148 := initial 65535 32768 2 233970423115425145545378039958152057148

theorem continuation_727 : finish 65535 32768 state_727_0 = [2,7,23,37,67,607,1979,13327,13799] := by
  rw [finish_steps 65535 32256 512 state_727_0, block_727_0]
  rw [finish_steps 65535 31744 512 state_727_1, block_727_1]
  rw [finish_steps 65535 31232 512 state_727_2, block_727_2]
  rw [finish_steps 65535 30720 512 state_727_3, block_727_3]
  rw [finish_steps 65535 30208 512 state_727_4, block_727_4]
  rw [finish_steps 65535 29696 512 state_727_5, block_727_5]
  rw [finish_steps 65535 29184 512 state_727_6, block_727_6]
  rw [finish_steps 65535 28672 512 state_727_7, block_727_7]
  rw [finish_steps 65535 28160 512 state_727_8, block_727_8]
  rw [finish_steps 65535 27648 512 state_727_9, block_727_9]
  rw [finish_steps 65535 27136 512 state_727_10, block_727_10]
  rw [finish_steps 65535 26624 512 state_727_11, block_727_11]
  rw [finish_steps 65535 26112 512 state_727_12, block_727_12]
  rw [finish_steps 65535 25600 512 state_727_13, block_727_13]
  rw [finish_steps 65535 25088 512 state_727_14, block_727_14]
  rw [finish_steps 65535 24576 512 state_727_15, block_727_15]
  rw [finish_steps 65535 24064 512 state_727_16, block_727_16]
  rw [finish_steps 65535 23552 512 state_727_17, block_727_17]
  rw [finish_steps 65535 23040 512 state_727_18, block_727_18]
  rw [finish_steps 65535 22528 512 state_727_19, block_727_19]
  rw [finish_steps 65535 22016 512 state_727_20, block_727_20]
  rw [finish_steps 65535 21504 512 state_727_21, block_727_21]
  rw [finish_steps 65535 20992 512 state_727_22, block_727_22]
  rw [finish_steps 65535 20480 512 state_727_23, block_727_23]
  rw [finish_steps 65535 19968 512 state_727_24, block_727_24]
  rw [finish_steps 65535 19456 512 state_727_25, block_727_25]
  rw [finish_steps 65535 18944 512 state_727_26, block_727_26]
  rw [finish_steps 65535 18432 512 state_727_27, block_727_27]
  rw [finish_steps 65535 17920 512 state_727_28, block_727_28]
  rw [finish_steps 65535 17408 512 state_727_29, block_727_29]
  rw [finish_steps 65535 16896 512 state_727_30, block_727_30]
  rw [finish_steps 65535 16384 512 state_727_31, block_727_31]
  rw [finish_steps 65535 15872 512 state_727_32, block_727_32]
  rw [finish_steps 65535 15360 512 state_727_33, block_727_33]
  rw [finish_steps 65535 14848 512 state_727_34, block_727_34]
  rw [finish_steps 65535 14336 512 state_727_35, block_727_35]
  rw [finish_steps 65535 13824 512 state_727_36, block_727_36]
  rw [finish_steps 65535 13312 512 state_727_37, block_727_37]
  rw [finish_steps 65535 12800 512 state_727_38, block_727_38]
  rw [finish_steps 65535 12288 512 state_727_39, block_727_39]
  rw [finish_steps 65535 11776 512 state_727_40, block_727_40]
  rw [finish_steps 65535 11264 512 state_727_41, block_727_41]
  rw [finish_steps 65535 10752 512 state_727_42, block_727_42]
  rw [finish_steps 65535 10240 512 state_727_43, block_727_43]
  rw [finish_steps 65535 9728 512 state_727_44, block_727_44]
  rw [finish_steps 65535 9216 512 state_727_45, block_727_45]
  rw [finish_steps 65535 8704 512 state_727_46, block_727_46]
  rw [finish_steps 65535 8192 512 state_727_47, block_727_47]
  rw [finish_steps 65535 7680 512 state_727_48, block_727_48]
  rw [finish_steps 65535 7168 512 state_727_49, block_727_49]
  rw [finish_steps 65535 6656 512 state_727_50, block_727_50]
  rw [finish_steps 65535 6144 512 state_727_51, block_727_51]
  rw [finish_steps 65535 5632 512 state_727_52, block_727_52]
  rw [finish_steps 65535 5120 512 state_727_53, block_727_53]
  rw [finish_steps 65535 4608 512 state_727_54, block_727_54]
  rw [finish_steps 65535 4096 512 state_727_55, block_727_55]
  rw [finish_steps 65535 3584 512 state_727_56, block_727_56]
  rw [finish_steps 65535 3072 512 state_727_57, block_727_57]
  rw [finish_steps 65535 2560 512 state_727_58, block_727_58]
  rw [finish_steps 65535 2048 512 state_727_59, block_727_59]
  rw [finish_steps 65535 1536 512 state_727_60, block_727_60]
  rw [finish_steps 65535 1024 512 state_727_61, block_727_61]
  rw [finish_steps 65535 512 512 state_727_62, block_727_62]
  rw [finish_steps 65535 0 512 state_727_63, block_727_63]
  decide +kernel

theorem trial_727 : SubgroupPlan57.trialFrom 65535 32768 2 233970423115425145545378039958152057148 = [2,7,23,37,67,607,1979,13327,13799] :=
  initial_727.symm.trans continuation_727

end Cryptopals.CurveTrialCertificates59
