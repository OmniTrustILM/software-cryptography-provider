package com.otilm.cp.soft.collection;

import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.IntegerAttributeContentV2;
import java.util.List;
import org.springframework.lang.Nullable;

public enum RsaKeySize {
    RSA_1024(1024),
    RSA_2048(2048),
    RSA_4096(4096);

    private static final RsaKeySize[] VALUES;

    static {
        VALUES = values();
    }

    private final int size;

    RsaKeySize(int size) {
        this.size = size;
    }

    public int getSize() {
        return size;
    }

    @Override
    public String toString() {
        return this.size + " " + name();
    }

    public static RsaKeySize valueOf(int size) {
        RsaKeySize alg = resolve(size);
        if (alg == null) {
            throw new IllegalArgumentException("No matching constant for [" + size + "]");
        }
        return alg;
    }

    @Nullable
    public static RsaKeySize resolve(int size) {
        // Use cached VALUES instead of values() to prevent array allocation.
        for (RsaKeySize alg : VALUES) {
            if (alg.size == size) {
                return alg;
            }
        }
        return null;
    }

    public static List<BaseAttributeContentV2<?>> asIntegerAttributeContentList() {
        return List.of(values()).stream().<BaseAttributeContentV2<?>>map(RsaKeySize::toAttributeContent).toList();
    }

    /** The form option for this constant. A reported value repeats it. */
    public IntegerAttributeContentV2 toAttributeContent() {
        return new IntegerAttributeContentV2(name(), getSize());
    }
}
