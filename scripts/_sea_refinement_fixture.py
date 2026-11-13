"""Independent finite ordering/map fixtures for the manual SEA refinement routes."""

from hashlib import sha256
from itertools import product
from types import SimpleNamespace


CSHARP = r"""
static class RefinementChecks
{
    private static int Value(int step, int key) => key == int.MaxValue ? int.MaxValue-step
        : step % 2 == 0 ? step*101-key : -step*97;

    private static int[] Digits(int encoded, int length, int radix)
    {
        var values = new int[length];
        for (int index=length-1; index>=0; --index) { values[index]=encoded%radix; encoded/=radix; }
        return values;
    }

    internal static object Run()
    {
        using var pendingHash = System.Security.Cryptography.IncrementalHash.CreateHash(
            System.Security.Cryptography.HashAlgorithmName.SHA256);
        int pendingCases=0;
        for (int length=0; length<=6; ++length)
        for (int encoded=0, count=(int)Math.Pow(5,length); encoded<count; ++encoded)
        {
            int[] sizes=Digits(encoded,length,5);
            var observations=sizes.Select((size,index) => new SeaPrimeObservation(100+index,"fixture",
                Enumerable.Range(0,size).ToArray())).ToArray();
            foreach (bool verified in new[] { false,true })
            foreach (bool manual in new[] { false,true })
            {
                int[] eligible=Enumerable.Range(0,length).Where(index => sizes[index]>1).ToArray();
                int[] expected=verified ? eligible : eligible.OrderByDescending(index => sizes[index]).ThenBy(index => index).ToArray();
                int[] actual=SeaRefinement.PendingIndices(observations,verified,manual);
                if (!actual.SequenceEqual(expected)) throw new InvalidOperationException("Pending order mismatch.");
                string row=$"{length}|{string.Join(",",sizes)}|{(verified?1:0)}|{(manual?1:0)}:{string.Join(",",actual)};";
                pendingHash.AppendData(System.Text.Encoding.ASCII.GetBytes(row));
                ++pendingCases;
            }
        }
        var traces=new List<int[]>();
        for (int length=0; length<=5; ++length)
            for (int encoded=0, count=(int)Math.Pow(3,length); encoded<count; ++encoded)
                traces.Add(Digits(encoded,length,3));
        traces.Add([0,int.MaxValue,0,int.MaxValue]);
        traces.Add([97,0,97,int.MaxValue]);
        traces.Add([int.MaxValue]);
        using var cacheHash = System.Security.Cryptography.IncrementalHash.CreateHash(
            System.Security.Cryptography.HashAlgorithmName.SHA256);
        int cacheReads=0;
        for (int fixture=0; fixture<traces.Count; ++fixture)
        foreach (bool manual in new[] { false,true })
        {
            int[] keys=traces[fixture];
            var cache=new SeaRefinement.ExactResidueCache(manual);
            for (int step=0; step<=keys.Length; ++step)
            {
                if (step>0) cache.Put(keys[step-1],Value(step-1,keys[step-1]));
                foreach (int key in new[] { 0,1,2,97,int.MaxValue })
                {
                    int? expected=null,actual=null;
                    for (int earlier=step-1; earlier>=0; --earlier)
                        if (keys[earlier]==key) { expected=Value(earlier,key); break; }
                    try { actual=cache.Get(key); } catch (KeyNotFoundException) { }
                    if (actual!=expected) throw new InvalidOperationException("Exact cache mismatch.");
                    string value=actual is null ? "x" : actual.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    cacheHash.AppendData(System.Text.Encoding.ASCII.GetBytes($"{fixture}|{(manual?1:0)}|{step}|{key}:{value};"));
                    ++cacheReads;
                }
            }
        }
        return new { pendingCases,cacheReads,
            pendingSha256=Convert.ToHexString(pendingHash.GetHashAndReset()).ToLowerInvariant(),
            cacheSha256=Convert.ToHexString(cacheHash.GetHashAndReset()).ToLowerInvariant() };
    }
}
"""


def extend_csharp(controller: str) -> str:
    target = 'Console.WriteLine(JsonSerializer.Serialize(output));'
    assert controller.count(target) == 1
    return controller.replace(target, 'var primitives=RefinementChecks.Run();\n'
        'Console.WriteLine(JsonSerializer.Serialize(new { controllers=output, primitives }));') + CSHARP


def check_python() -> dict:
    from Python.Set8.sea_refinement import ExactResidueCache, pending_indices

    pending_hash, cache_hash = sha256(), sha256()
    pending_cases = cache_reads = 0
    for length in range(7):
        for sizes in product(range(5), repeat=length):
            observations = [SimpleNamespace(candidates=tuple(range(size))) for size in sizes]
            for verified in [False, True]:
                for manual in [False, True]:
                    eligible = [index for index, size in enumerate(sizes) if size > 1]
                    expected = eligible if verified else sorted(eligible, key=lambda index: (-sizes[index], index))
                    actual = pending_indices(observations, verified=verified, manual=manual)
                    assert actual == expected, (sizes, verified, manual, actual, expected)
                    row = f"{length}|{','.join(map(str, sizes))}|{int(verified)}|{int(manual)}:{','.join(map(str, actual))};"
                    pending_hash.update(row.encode('ascii'))
                    pending_cases += 1
    largest = 2**31 - 1
    traces = [keys for length in range(6) for keys in product(range(3), repeat=length)]
    traces += [(0, largest, 0, largest), (97, 0, 97, largest), (largest,)]

    def value(step: int, key: int) -> int:
        return largest-step if key == largest else step*101-key if step % 2 == 0 else -step*97

    for fixture, keys in enumerate(traces):
        for manual in [False, True]:
            cache = ExactResidueCache(manual=manual)
            for step in range(len(keys)+1):
                if step:
                    cache.put(keys[step-1], value(step-1, keys[step-1]))
                for key in [0, 1, 2, 97, largest]:
                    earlier = next((index for index in range(step-1, -1, -1) if keys[index] == key), None)
                    expected = None if earlier is None else value(earlier, key)
                    try:
                        actual = cache.get(key)
                    except KeyError:
                        actual = None
                    assert actual == expected, (keys, manual, step, key, actual, expected)
                    row = f"{fixture}|{int(manual)}|{step}|{key}:{'x' if actual is None else actual};"
                    cache_hash.update(row.encode('ascii'))
                    cache_reads += 1
    return dict(pendingCases=pending_cases, cacheReads=cache_reads,
        pendingSha256=pending_hash.hexdigest(), cacheSha256=cache_hash.hexdigest())
