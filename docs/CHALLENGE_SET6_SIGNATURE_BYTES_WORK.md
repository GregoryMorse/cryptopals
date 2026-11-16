# F06-B: derive the actual fixed-width byte prefix

The 150-name signature arithmetic component is accepted in commit `4bfb89e4`.
F06 itself remains open. Its integer `PrefixWindow` result needs composition
with the actual fixed-width base-256 decoder before byte-parser acceptance is
claimed. This is a required pure-mathematics join, not a native handoff.

1. Prove `decodeInteger (fixedBytes width value) = value` for every value
   below `256^width`, including empty and zero-width cases.
2. For every header byte list, tail width and value in the integer prefix
   window at scale `256^width`, construct the suffix bytes and prove exact
   concatenation with `fixedBytes (header.length+width) value`.
3. Compose the actual modular-power verifier value with the returned Newton
   constructor. Prove byte-prefix acceptance, exact total width and full
   no-answer/wrong-prefix exclusion on the admitted input domain.
4. Freshly check both new source/query modules, retain all development
   evidence and join this receipt with the 150-name component for F06.

This bounded composition uses the accepted fixed-width inverse and append
decoding results. Allow 0.25–0.75 focused hours within the F06 work budget;
there is no new paper, population assumption or probability relaxation.
No accepted source or helper is changed. Internal memory stays at 2048 MiB;
the identical contained-import envelope from the prior component justifies
4096 MiB OS caps. Source/model/standard-axiom verification remains mandatory.
