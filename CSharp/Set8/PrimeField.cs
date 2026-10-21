using System.Numerics;

namespace Cryptopals.Set8;

internal sealed class SquareRootSearchExhausted() : ArithmeticException("Nonresidue search budget exhausted.");

/// <summary>Manual prime-field root route; Curves retains the built-in-power reference.</summary>
internal static class PrimeField
{
    internal static int LegendreManual(BigInteger value, BigInteger prime)
    {
        if (prime < 3 || prime.IsEven) throw new ArgumentException("Expected an odd prime.");
        BigInteger symbol = NumberTheory.PowModManual(value, (prime - 1) / 2, prime);
        if (symbol == prime - 1) return -1;
        if (symbol != 0 && symbol != 1) throw new ArgumentException("Euler criterion failed.");
        return (int)symbol;
    }

    internal static BigInteger? SquareRootManual(BigInteger value, BigInteger prime, int? nonresidueBudget = null)
    {
        if (prime < 2) throw new ArgumentException("Expected a prime.");
        if (nonresidueBudget < 0) throw new ArgumentOutOfRangeException(nameof(nonresidueBudget));
        value = NumberTheory.Mod(value, prime);
        if (prime == 2 || value.IsZero) return value;
        if (LegendreManual(value, prime) != 1) return null;
        BigInteger root;
        if (prime % 4 == 3) root = NumberTheory.PowModManual(value, (prime + 1) / 4, prime);
        else
        {
            BigInteger odd = prime - 1;
            int exponent = 0;
            while (odd.IsEven) { odd >>= 1; ++exponent; }
            BigInteger nonresidue = 2;
            int attempted = 0;
            while (nonresidue < prime)
            {
                if (nonresidueBudget is not null && attempted == nonresidueBudget)
                    throw new SquareRootSearchExhausted();
                ++attempted;
                if (LegendreManual(nonresidue, prime) == -1) break;
                ++nonresidue;
            }
            if (nonresidue == prime) throw new ArgumentException("No quadratic nonresidue.");
            root = NumberTheory.PowModManual(value, (odd + 1) / 2, prime);
            BigInteger residue = NumberTheory.PowModManual(value, odd, prime);
            BigInteger factor = NumberTheory.PowModManual(nonresidue, odd, prime);
            while (residue != 1)
            {
                int index = 0;
                BigInteger square = residue;
                while (index < exponent && square != 1)
                {
                    square = square * square % prime;
                    ++index;
                }
                if (index >= exponent) throw new ArithmeticException("Tonelli-Shanks order invariant failed.");
                BigInteger adjustment = NumberTheory.PowModManual(factor,
                    BigInteger.One << (exponent - index - 1), prime);
                root = root * adjustment % prime;
                residue = residue * adjustment * adjustment % prime;
                factor = adjustment * adjustment % prime;
                exponent = index;
            }
        }
        if (root * root % prime != value) throw new ArithmeticException("Square-root verification failed.");
        return BigInteger.Min(root, prime - root);
    }
}
