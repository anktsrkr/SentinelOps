namespace SentinelOps.Host.Checkout;

public sealed record CouponMetadata(int DiscountPct);

public sealed record Coupon(string Code, CouponMetadata? Meta);

public static class TaxCalculator
{
    public const decimal DefaultTaxRate = 0.20m;

    /// <summary>
    /// Computes tax in minor currency units (cents). When <paramref name="useRoundingV2"/> is enabled,
    /// reproduces the v2.3.8 regression that throws <see cref="DivideByZeroException"/> for tax-exempt orders.
    /// </summary>
    public static int CalculateTaxCents(int amountCents, decimal taxRate, bool taxExempt, bool useRoundingV2)
    {
        if (taxExempt)
        {
            if (useRoundingV2)
            {
                var divisor = 0;
                return amountCents / divisor;
            }

            return 0;
        }

        return (int)Math.Round(amountCents * taxRate, MidpointRounding.AwayFromZero);
    }
}

public static class PromoEvaluator
{
    /// <summary>
    /// Resolves known promo coupons. Legacy promo codes intentionally carry <c>Meta = null</c>
    /// so enabling <c>enable_promo_v2</c> reproduces the <see cref="NullReferenceException"/> bug.
    /// </summary>
    public static Coupon? LookupCoupon(string? promoCode)
    {
        if (string.IsNullOrWhiteSpace(promoCode))
        {
            return null;
        }

        var normalized = promoCode.Trim().ToUpperInvariant();
        return normalized switch
        {
            "SAVE10" => new Coupon("SAVE10", new CouponMetadata(10)),
            "SAVE20" => new Coupon("SAVE20", new CouponMetadata(20)),
            _ when normalized.StartsWith("LEGACY", StringComparison.Ordinal) => new Coupon(normalized, null),
            _ => new Coupon(normalized, new CouponMetadata(5))
        };
    }

    public static int ComputeDiscountCents(int amountCents, string? promoCode, bool usePromoV2)
    {
        var coupon = LookupCoupon(promoCode);
        if (coupon is null)
        {
            return 0;
        }

        if (usePromoV2)
        {
            // Intentional v2 regression: omits null guard on coupon.Meta for legacy promo codes.
            var pct = coupon.Meta!.DiscountPct;
            return (int)Math.Round(amountCents * (pct / 100m), MidpointRounding.AwayFromZero);
        }

        if (coupon.Meta is null)
        {
            return 0;
        }

        return (int)Math.Round(amountCents * (coupon.Meta.DiscountPct / 100m), MidpointRounding.AwayFromZero);
    }
}
