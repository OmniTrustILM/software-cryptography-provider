package com.otilm.cp.soft.service.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.v2.content.BooleanAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.IntegerAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.cryptography.key.CreateKeyRequestDto;
import com.otilm.api.model.connector.cryptography.key.KeyDataResponseDto;
import com.otilm.api.model.connector.cryptography.key.KeyPairDataResponseDto;
import com.otilm.api.model.connector.cryptography.key.value.CustomKeyValue;
import com.otilm.api.model.connector.cryptography.key.value.KeyValue;
import com.otilm.api.model.connector.cryptography.key.value.RawKeyValue;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.cp.soft.attribute.EcdsaKeyAttributes;
import com.otilm.cp.soft.attribute.FalconKeyAttributes;
import com.otilm.cp.soft.attribute.KeyAttributes;
import com.otilm.cp.soft.attribute.MLDSAKeyAttributes;
import com.otilm.cp.soft.attribute.MLKEMAttributes;
import com.otilm.cp.soft.attribute.RsaKeyAttributes;
import com.otilm.cp.soft.attribute.SLHDSAKeyAttributes;
import com.otilm.cp.soft.collection.EcdsaCurveName;
import com.otilm.cp.soft.collection.FalconDegree;
import com.otilm.cp.soft.collection.MLDSASecurityCategory;
import com.otilm.cp.soft.collection.MLKEMSecurityCategory;
import com.otilm.cp.soft.collection.RsaKeySize;
import com.otilm.cp.soft.collection.SLHDSAHash;
import com.otilm.cp.soft.collection.SLHDSASecurityCategory;
import com.otilm.cp.soft.collection.SLHDSASignatureMode;
import com.otilm.cp.soft.dao.entity.KeyData;
import com.otilm.cp.soft.dao.entity.TokenInstance;
import com.otilm.cp.soft.dao.repository.KeyDataRepository;
import com.otilm.cp.soft.exception.KeyManagementException;
import com.otilm.cp.soft.exception.TokenInstanceException;
import com.otilm.cp.soft.metrics.ConnectorEvent;
import com.otilm.cp.soft.metrics.ConnectorMetrics;
import com.otilm.cp.soft.service.KeyDataCacheService;
import com.otilm.cp.soft.service.KeyManagementService;
import com.otilm.cp.soft.service.TokenInstanceService;
import com.otilm.cp.soft.util.ImportedKeyMaterial;
import com.otilm.cp.soft.util.ImportedKeyStore;
import com.otilm.cp.soft.util.KeyStoreUtil;
import com.otilm.cp.soft.util.PrivateKeyDescriptor;
import jakarta.transaction.Transactional;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import org.apache.commons.lang3.RandomStringUtils;
import org.bouncycastle.jcajce.provider.asymmetric.mlkem.BCMLKEMPublicKey;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
@Transactional
public class KeyManagementServiceImpl implements KeyManagementService {

    private TokenInstanceService tokenInstanceService;
    private KeyDataRepository keyDataRepository;
    private KeyDataCacheService keyDataCacheService;
    private ConnectorMetrics connectorMetrics;

    @Override
    public KeyPairDataResponseDto createKeyPair(UUID uuid, CreateKeyRequestDto request) throws NotFoundException {
        return connectorMetrics.counting(ConnectorEvent.KEY_CREATED, () -> generateKeyPair(uuid, request));
    }

    private KeyPairDataResponseDto generateKeyPair(UUID uuid, CreateKeyRequestDto request) throws NotFoundException {
        // check if the token instance exists
        TokenInstance tokenInstance = tokenInstanceService.getTokenInstanceEntity(uuid);

        if (tokenInstance.getCode() == null) {
            throw new TokenInstanceException("Token is not activated.");
        }

        // load the keystore
        KeyStore keyStore = KeyStoreUtil.loadKeystore(tokenInstance.getData(), tokenInstance.getCode());

        // generate key inside the keystore
        final String algorithm = AttributeDefinitionUtils
                .getSingleItemAttributeContentValue(KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM,
                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                .getData();

        KeyAlgorithm cryptographicAlgorithm = KeyAlgorithm.findByCode(algorithm);

        // alias should be always present for every key
        final String alias = AttributeDefinitionUtils
                .getSingleItemAttributeContentValue(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS,
                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                .getData();

        requireAliasFree(alias, uuid);

        KeyPairDataResponseDto response = new KeyPairDataResponseDto();
        KeyData publicKey;
        KeyData privateKey;

        List<MetadataAttribute> metadata = new ArrayList<>();
        metadata.add(KeyAttributes.buildAliasMetadata(alias));

        String association = RandomStringUtils.secure().nextAlphanumeric(16);
        NewKeyContext keyContext = new NewKeyContext(alias, association, metadata, tokenInstance);

        switch (cryptographicAlgorithm) {
            case RSA -> {
                final int keySize = AttributeDefinitionUtils
                        .getSingleItemAttributeContentValue(RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE,
                                request.getCreateKeyAttributes(), IntegerAttributeContentV2.class)
                        .getData();
                requireOfferedKeySize(keySize);
                KeyStoreUtil.generateRsaKey(keyStore, alias, keySize, tokenInstance.getCode());

                // create public key
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.RSA, KeyFormat.SPKI,
                        KeyStoreUtil.spkiKeyValueFromKeyStore(keyStore, alias), keySize);

                // create private key
                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues.put("location", "managed by external token");
                customKeyValue.setValues(customKeyValues);

                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.RSA, KeyFormat.CUSTOM,
                        customKeyValue, keySize);
            }
            case ECDSA -> {
                final EcdsaCurveName curveName = EcdsaCurveName
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(EcdsaKeyAttributes.ATTRIBUTE_DATA_ECDSA_CURVE,
                                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                                .getReference());

                KeyStoreUtil.generateEcdsaKey(keyStore, alias, curveName, tokenInstance.getCode());

                // create public key
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.ECDSA, KeyFormat.SPKI,
                        KeyStoreUtil.spkiKeyValueFromKeyStore(keyStore, alias), curveName.getSize() * 2);

                // create private key
                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues.put(PrivateKeyDescriptor.CURVE_NAME, curveName.name());
                customKeyValues.put("curve.description", curveName.getDescription());
                customKeyValue.setValues(customKeyValues);

                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.ECDSA, KeyFormat.CUSTOM,
                        customKeyValue, curveName.getSize());

            }
            case FALCON -> {
                final int degree = AttributeDefinitionUtils
                        .getSingleItemAttributeContentValue(FalconKeyAttributes.ATTRIBUTE_DATA_FALCON_DEGREE,
                                request.getCreateKeyAttributes(), IntegerAttributeContentV2.class)
                        .getData();
                FalconDegree falconDegree = FalconDegree.resolve(degree);

                KeyStoreUtil.generateFalconKey(keyStore, alias, falconDegree, tokenInstance.getCode());

                // add metadata
                metadata.add(FalconKeyAttributes.buildFalconDegreeMetadata(degree));

                // prepare public key
                assert falconDegree != null;
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.FALCON, KeyFormat.SPKI,
                        KeyStoreUtil.spkiKeyValueFromKeyStore(keyStore, alias), falconDegree.getPublicKeySize());

                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues.put("degree", Integer.toString(degree));
                customKeyValue.setValues(customKeyValues);

                // prepare private key
                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.FALCON,
                        KeyFormat.CUSTOM, customKeyValue, falconDegree.getPrivateKeySize());
            }
            case MLDSA -> {
                final MLDSASecurityCategory level = MLDSASecurityCategory
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(MLDSAKeyAttributes.ATTRIBUTE_DATA_MLDSA_LEVEL,
                                        request.getCreateKeyAttributes(), IntegerAttributeContentV2.class)
                                .getData());

                final boolean forPreHash = AttributeDefinitionUtils
                        .getSingleItemAttributeContentValue(MLDSAKeyAttributes.ATTRIBUTE_DATA_MLDSA_PREHASH,
                                request.getCreateKeyAttributes(), BooleanAttributeContentV2.class)
                        .getData();

                KeyStoreUtil.generateMLDSAKey(keyStore, alias, level, forPreHash, tokenInstance.getCode());

                // add metadata

                // prepare public key
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.MLDSA, KeyFormat.SPKI,
                        KeyStoreUtil.spkiKeyValueFromPrivateKey(keyStore, alias, tokenInstance.getCode()),
                        level.getPublicKeySize());

                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues
                        .put(PrivateKeyDescriptor.MLDSA_LEVEL, Integer.toString(level.getNistSecurityCategory()));
                customKeyValues.put("prehash", String.valueOf(forPreHash));
                customKeyValue.setValues(customKeyValues);

                // prepare private key
                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.MLDSA, KeyFormat.CUSTOM,
                        customKeyValue, level.getPrivateKeySize());
            }
            case SLHDSA -> {
                final SLHDSAHash hash = SLHDSAHash
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_HASH,
                                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                                .getReference());

                final SLHDSASecurityCategory slhDsaSecurityCategory = SLHDSASecurityCategory
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(
                                        SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SECURITY_CATEGORY,
                                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                                .getReference());

                final SLHDSASignatureMode tradeoff = SLHDSASignatureMode
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(
                                        SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_SIGNATURE_MODE,
                                        request.getCreateKeyAttributes(), StringAttributeContentV2.class)
                                .getReference());

                final boolean preHashKey = AttributeDefinitionUtils
                        .getSingleItemAttributeContentValue(SLHDSAKeyAttributes.ATTRIBUTE_DATA_SLHDSA_PREHASH,
                                request.getCreateKeyAttributes(), BooleanAttributeContentV2.class)
                        .getData();

                KeyStoreUtil
                        .generateSlhDsaKey(keyStore, alias, hash, slhDsaSecurityCategory, tradeoff, preHashKey,
                                tokenInstance.getCode());

                // add metadata

                // prepare public key
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.SLHDSA, KeyFormat.SPKI,
                        KeyStoreUtil.spkiKeyValueFromKeyStore(keyStore, alias),
                        slhDsaSecurityCategory.getPublicKeySize());

                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues
                        .put(PrivateKeyDescriptor.SECURITY_CATEGORY, slhDsaSecurityCategory.getNistSecurityCategory());
                customKeyValues.put("hash", hash.getHashName());
                customKeyValues.put(PrivateKeyDescriptor.SLHDSA_TRADEOFF, tradeoff.name());
                customKeyValues.put("prehash", String.valueOf(preHashKey));
                customKeyValue.setValues(customKeyValues);

                // prepare private key
                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.SLHDSA,
                        KeyFormat.CUSTOM, customKeyValue, slhDsaSecurityCategory.getPrivateKeySize());
            }
            case MLKEM -> {
                final MLKEMSecurityCategory securityCategory = MLKEMSecurityCategory
                        .valueOf(AttributeDefinitionUtils
                                .getSingleItemAttributeContentValue(MLKEMAttributes.ATTRIBUTE_DATA_MLKEM_LEVEL,
                                        request.getCreateKeyAttributes(), IntegerAttributeContentV2.class)
                                .getData());

                BCMLKEMPublicKey kemPublicKey = KeyStoreUtil
                        .generateMLKEMKey(keyStore, alias, securityCategory, tokenInstance.getCode());
                RawKeyValue keyValue = new RawKeyValue(Base64.getEncoder().encodeToString(kemPublicKey.getEncoded()));
                publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, KeyAlgorithm.MLKEM, KeyFormat.SPKI,
                        keyValue, securityCategory.getPublicKeySize());

                CustomKeyValue customKeyValue = new CustomKeyValue();
                HashMap<String, String> customKeyValues = new HashMap<>();
                customKeyValues
                        .put(PrivateKeyDescriptor.SECURITY_CATEGORY,
                                String.valueOf(securityCategory.getNistSecurityCategory()));
                customKeyValue.setValues(customKeyValues);

                // prepare private key
                privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, KeyAlgorithm.MLKEM, KeyFormat.CUSTOM,
                        customKeyValue, securityCategory.getPrivateKeySize());

            }
            default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        }

        // store key inside token
        byte[] data = KeyStoreUtil.saveKeystore(keyStore, tokenInstance.getCode());
        tokenInstance.setData(data);

        // save token and return
        // Note: saveTokenInstance already schedules keystore cache eviction internally
        // (see TokenInstanceServiceImpl.saveTokenInstance), so no explicit evict call is needed here.
        tokenInstanceService.saveTokenInstance(tokenInstance);

        response.setPublicKeyData(publicKey.toKeyDataResponseDto());
        response.setPrivateKeyData(privateKey.toKeyDataResponseDto());

        return response;
    }

    @Override
    public KeyPairDataResponseDto storeImportedKeyPair(UUID uuid, String alias, ImportedKeyMaterial material)
            throws NotFoundException {
        return connectorMetrics.counting(ConnectorEvent.KEY_IMPORTED, () -> storeKeyPair(uuid, alias, material));
    }

    private KeyPairDataResponseDto storeKeyPair(UUID uuid, String alias, ImportedKeyMaterial material)
            throws NotFoundException {
        TokenInstance tokenInstance = tokenInstanceService.getTokenInstanceEntity(uuid);

        if (tokenInstance.getCode() == null) {
            throw new TokenInstanceException("Token is not activated.");
        }

        KeyStore keyStore = KeyStoreUtil.loadKeystore(tokenInstance.getData(), tokenInstance.getCode());

        requireAliasFree(alias, uuid);

        KeyAlgorithm algorithm = material.algorithm();
        ImportedKeyStore.store(keyStore, alias, algorithm, material.keyPair(), tokenInstance.getCode());

        List<MetadataAttribute> metadata = new ArrayList<>();
        metadata.add(KeyAttributes.buildAliasMetadata(alias));
        NewKeyContext keyContext = new NewKeyContext(alias, RandomStringUtils.secure().nextAlphanumeric(16), metadata,
                tokenInstance);

        // The public half travels as its own SubjectPublicKeyInfo, and the private half stays in the token, exactly
        // as a generated pair does.
        KeyData publicKey = createAndSaveKeyData(keyContext, KeyType.PUBLIC_KEY, algorithm, KeyFormat.SPKI,
                KeyStoreUtil.spkiKeyValueFromKeyStore(keyStore, alias),
                ImportedKeyStore.publicKeySize(algorithm, material.keyPair()));

        CustomKeyValue customKeyValue = PrivateKeyDescriptor.of(algorithm, material.keyPair());

        KeyData privateKey = createAndSaveKeyData(keyContext, KeyType.PRIVATE_KEY, algorithm, KeyFormat.CUSTOM,
                customKeyValue, ImportedKeyStore.privateKeySize(algorithm, material.keyPair()));

        tokenInstance.setData(KeyStoreUtil.saveKeystore(keyStore, tokenInstance.getCode()));
        tokenInstanceService.saveTokenInstance(tokenInstance);

        KeyPairDataResponseDto response = new KeyPairDataResponseDto();
        response.setPublicKeyData(publicKey.toKeyDataResponseDto());
        response.setPrivateKeyData(privateKey.toKeyDataResponseDto());
        return response;
    }

    @Override
    public void destroyKey(UUID uuid, UUID keyUuid) throws NotFoundException {
        connectorMetrics.counting(ConnectorEvent.KEY_DESTROYED, () -> {
            deleteKey(uuid, keyUuid);
            return null;
        });
    }

    private void deleteKey(UUID uuid, UUID keyUuid) throws NotFoundException {
        KeyData key = keyDataRepository
                .findByUuid(keyUuid)
                .orElseThrow(() -> new NotFoundException(KeyData.class, keyUuid));

        // remove key from the keystore only if it is private key
        // public key is removed automatically when private key is removed, however, we can keep it in the database
        if (key.getType() == KeyType.PRIVATE_KEY) {
            removeKeyFromKeyStore(uuid, key.getName());
        } else {
            tokenInstanceService.advanceVersion(uuid);
        }

        // delete key from the database
        keyDataRepository.delete(key);
        keyDataCacheService.evictAfterCommit(keyUuid);
    }

    private void removeKeyFromKeyStore(UUID tokenInstanceUuid, String alias) throws NotFoundException {
        // check if the token exists and if it is activated
        TokenInstance tokenInstance = tokenInstanceService.getTokenInstanceEntity(tokenInstanceUuid);
        if (tokenInstance.getCode() == null) {
            throw new TokenInstanceException("Token is not activated.");
        }

        // load the token
        KeyStore keyStore = KeyStoreUtil.loadKeystore(tokenInstance.getData(), tokenInstance.getCode());

        // destroy key, it should exist when it is found in the database
        KeyStoreUtil.deleteAliasFromKeyStore(keyStore, alias);

        // store updated token
        byte[] data = KeyStoreUtil.saveKeystore(keyStore, tokenInstance.getCode());
        tokenInstance.setData(data);

        // save token and return
        tokenInstanceService.saveTokenInstance(tokenInstance);
    }

    @Override
    public List<KeyDataResponseDto> listKeys(UUID uuid) throws NotFoundException {
        List<KeyData> keys = listKeyEntities(uuid);
        return keys.stream().map(KeyData::toKeyDataResponseDto).toList();
    }

    @Override
    public List<KeyData> listKeyEntities(UUID uuid) throws NotFoundException {
        TokenInstance tokenInstance = tokenInstanceService.getTokenInstanceEntity(uuid);
        return keyDataRepository.findAllByTokenInstanceUuid(tokenInstance.getUuid());
    }

    @Override
    public KeyDataResponseDto getKey(UUID uuid, UUID keyUuid) throws NotFoundException {
        KeyData key = getKeyEntity(uuid, keyUuid);
        return key.toKeyDataResponseDto();
    }

    @Override
    public KeyData getKeyEntity(UUID uuid, UUID keyUuid) throws NotFoundException {
        return keyDataRepository.findByUuid(keyUuid).orElseThrow(() -> new NotFoundException(KeyData.class, keyUuid));
    }

    /**
     * The parts of a key row that are the same for both keys of a generated pair. The metadata list is the caller's, so
     * entries an algorithm adds before creating its keys are seen here.
     */
    private record NewKeyContext(String alias, String association, List<MetadataAttribute> metadata,
            TokenInstance tokenInstance) {
    }

    /**
     * Refuses an RSA key of a size this connector does not offer. Every other algorithm states its parameter set
     * through an enumeration and so refuses one it does not hold on its own; an RSA size is a plain number, and the
     * published attribute naming the sizes was all that stood between a request and a key of any size at all.
     */
    private static void requireOfferedKeySize(int keySize) {
        if (RsaKeySize.resolve(keySize) == null) {
            throw new ValidationException(
                    ValidationError.create("An RSA key of " + keySize + " bits is not a key this token offers"));
        }
    }

    /**
     * The metadata a key is answered with: what both halves of its pair share, and the reference that names this one
     * alone. The two halves share an alias, so the reference is the only thing in the metadata that tells them apart,
     * and a caller holding a key it was answered with has to be able to name it again.
     */
    private static List<MetadataAttribute> describing(List<MetadataAttribute> shared, UUID uuid) {
        List<MetadataAttribute> own = new ArrayList<>(shared);
        own.add(KeyAttributes.buildKeyReferenceMetadata(uuid.toString()));
        return own;
    }

    private KeyData createAndSaveKeyData(NewKeyContext context, KeyType type, KeyAlgorithm algorithm, KeyFormat format,
            KeyValue value, int length) {
        KeyData keyData = new KeyData();
        keyData.setUuid(UUID.randomUUID());
        keyData.setName(context.alias());
        keyData.setAssociation(context.association());
        keyData.setType(type);
        keyData.setAlgorithm(algorithm);
        keyData.setFormat(format);
        keyData.setValue(value);
        keyData.setLength(length);
        keyData.setMetadata(describing(context.metadata(), keyData.getUuid()));
        keyData.setTokenInstance(context.tokenInstance());

        keyDataRepository.save(keyData);
        keyDataCacheService.evictAfterCommit(keyData.getUuid());

        return keyData;
    }

    /**
     * Refuses an alias the token already holds a key under. A keystore tells two aliases apart without regard to case,
     * so this has to as well: were it not to, a second key could take the place of the first inside the keystore while
     * both kept a row of their own, and every later read of either alias would reach one key.
     */
    private void requireAliasFree(String alias, UUID tokenInstanceUuid) {
        if (!keyDataRepository.findByNameIgnoreCaseAndTokenInstanceUuid(alias, tokenInstanceUuid).isEmpty()) {
            throw new KeyManagementException("Key with alias '" + alias + "' already exists.");
        }
    }

    @Autowired
    public void setTokenInstanceService(TokenInstanceService tokenInstanceService) {
        this.tokenInstanceService = tokenInstanceService;
    }

    @Autowired
    public void setKeyDataRepository(KeyDataRepository keyDataRepository) {
        this.keyDataRepository = keyDataRepository;
    }

    @Autowired
    public void setKeyDataCacheService(KeyDataCacheService keyDataCacheService) {
        this.keyDataCacheService = keyDataCacheService;
    }

    @Autowired
    public void setConnectorMetrics(ConnectorMetrics connectorMetrics) {
        this.connectorMetrics = connectorMetrics;
    }
}
