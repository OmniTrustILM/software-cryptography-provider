package com.otilm.cp.soft.attribute;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.IntegerAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.connector.cryptography.key.value.CustomKeyValue;
import com.otilm.cp.soft.collection.RsaKeySize;
import com.otilm.cp.soft.dao.entity.KeyData;
import com.otilm.cp.soft.util.PrivateKeyDescriptor;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** The create form's values describing a key the token holds, as a resolution reports them. */
public final class CreateKeyValues {

    private CreateKeyValues() {
    }

    /**
     * Describes the key from its row and stored descriptor, under the UUID and name of each value's published V2
     * definition so Core can find it; an unreadable entry leaves its value out.
     */
    public static List<RequestAttribute> of(KeyData privateKey) {
        KeyAlgorithm algorithm = privateKey.getAlgorithm();
        List<RequestAttribute> values = new ArrayList<>();
        values
                .add(value(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS_UUID, KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS,
                        new StringAttributeContentV2(privateKey.getName())));
        values
                .add(value(KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM_UUID, KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM,
                        KeyAttributes.algorithmOption(algorithm)));
        Map<String, String> descriptor = descriptorOf(privateKey);
        switch (algorithm) {
            case RSA -> values
                    .add(value(RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE_UUID,
                            RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE, rsaKeySize(privateKey.getLength())));
            case ECDSA -> PrivateKeyDescriptor
                    .statedCurve(descriptor)
                    .ifPresent(curve -> values
                            .add(value(EcdsaKeyAttributes.ATTRIBUTE_DATA_ECDSA_CURVE_UUID,
                                    EcdsaKeyAttributes.ATTRIBUTE_DATA_ECDSA_CURVE, curve.toAttributeContent())));
            case MLDSA -> PrivateKeyDescriptor
                    .statedMlDsaCategory(descriptor)
                    .ifPresent(level -> values
                            .add(value(MLDSAKeyAttributes.ATTRIBUTE_DATA_MLDSA_LEVEL_UUID,
                                    MLDSAKeyAttributes.ATTRIBUTE_DATA_MLDSA_LEVEL, level.toAttributeContent())));
            case SLHDSA -> {
                PrivateKeyDescriptor
                        .statedSlhDsaCategory(descriptor)
                        .ifPresent(category -> values
                                .add(value(SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SECURITY_CATEGORY_UUID,
                                        SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SECURITY_CATEGORY,
                                        category.toAttributeContent())));
                PrivateKeyDescriptor
                        .statedSlhDsaMode(descriptor)
                        .ifPresent(mode -> values
                                .add(value(SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SIGNATURE_MODE_UUID,
                                        SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SIGNATURE_MODE,
                                        mode.toAttributeContent())));
            }
            case MLKEM -> PrivateKeyDescriptor
                    .statedMlKemCategory(descriptor)
                    .ifPresent(level -> values
                            .add(value(MLKEMAttributes.ATTRIBUTE_DATA_MLKEM_LEVEL_UUID,
                                    MLKEMAttributes.ATTRIBUTE_DATA_MLKEM_LEVEL, level.toAttributeContent())));
            default -> {
                // Falcon's form asks for no parameters, and the cases above cover every other algorithm V2 creates
            }
        }
        return values;
    }

    /** An imported RSA key may have a size the form does not offer. Its value then carries the bare size. */
    private static IntegerAttributeContentV2 rsaKeySize(int length) {
        RsaKeySize offered = RsaKeySize.resolve(length);
        return offered == null
                ? new IntegerAttributeContentV2(String.valueOf(length), length)
                : offered.toAttributeContent();
    }

    private static Map<String, String> descriptorOf(KeyData privateKey) {
        return privateKey.getValue() instanceof CustomKeyValue custom && custom.getValues() != null
                ? custom.getValues()
                : Map.of();
    }

    private static RequestAttribute value(String uuid, String name, BaseAttributeContentV2<?> content) {
        return KeyAttributes.v2Value(UUID.fromString(uuid), name, content);
    }
}
