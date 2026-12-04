package com.otilm.cp.soft.collection;

import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;

import java.util.List;
import java.util.stream.Stream;
import org.springframework.lang.Nullable;

public enum SLHDSASecurityCategory {
    CATEGORY_1("1", 256, 512, "128"),
    CATEGORY_3("3", 384, 768, "192"),
    CATEGORY_5("5", 512, 1024, "256");

    private static final SLHDSASecurityCategory[] VALUES;

    static {
        VALUES = values();
    }

    private final String nistSecurityCategory;
    private final int publicKeySize;
    private final int privateKeySize;
    private final String securityParameterLength;

    SLHDSASecurityCategory(String nistSecurityCategory, int publicKeySize, int privateKeySize,
            String securityParameterLength) {
        this.nistSecurityCategory = nistSecurityCategory;
        this.publicKeySize = publicKeySize;
        this.privateKeySize = privateKeySize;
        this.securityParameterLength = securityParameterLength;
    }

    public String getNistSecurityCategory() {
        return nistSecurityCategory;
    }

    public int getPublicKeySize() {
        return publicKeySize;
    }

    public int getPrivateKeySize() {
        return privateKeySize;
    }

    public String getSecurityParameterLength() {
        return securityParameterLength;
    }

    @Override
    public String toString() {
        return nistSecurityCategory;
    }

    @Nullable
    public static SLHDSASecurityCategory resolve(String nistSecurityCategory) {
        for (SLHDSASecurityCategory category : VALUES) {
            if (category.nistSecurityCategory.equals(nistSecurityCategory)) {
                return category;
            }
        }
        return null;
    }

    public static List<BaseAttributeContentV2<?>> asStringAttributeContentList() {
        return Stream.of(values()).<BaseAttributeContentV2<?>>map(SLHDSASecurityCategory::toAttributeContent).toList();
    }

    /** The form option for this constant. A reported value repeats it. */
    public StringAttributeContentV2 toAttributeContent() {
        return new StringAttributeContentV2(name(), getNistSecurityCategory());
    }
}
