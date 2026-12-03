package com.otilm.cp.soft.api.v2;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.cryptography.key.KeyRequestType;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.common.v2.OperationExecutionMode;
import com.otilm.api.model.connector.cryptography.key.value.CustomKeyValue;
import com.otilm.api.model.connector.cryptography.key.value.SpkiKeyValue;
import com.otilm.api.model.connector.cryptography.v2.key.CreateKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.DestroyKeyRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyEntryStatus;
import com.otilm.api.model.connector.cryptography.v2.key.KeyExportableAttribute;
import com.otilm.api.model.connector.cryptography.v2.key.KeyHandleV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyPairDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.KeyResolutionV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListKeysResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListedKeyEntryV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ListedKeyPairV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PrivateKeyDataV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.PublicKeyDataResponseV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysRequestV2Dto;
import com.otilm.api.model.connector.cryptography.v2.key.ResolveKeysResponseV2Dto;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.cp.soft.attribute.EcdsaKeyAttributes;
import com.otilm.cp.soft.attribute.KeyAttributes;
import com.otilm.cp.soft.attribute.KeySpecV2Attributes;
import com.otilm.cp.soft.attribute.RsaKeyAttributes;
import com.otilm.cp.soft.collection.EcdsaCurveName;
import com.otilm.cp.soft.dao.entity.KeyData;
import com.otilm.cp.soft.dao.entity.TokenInstance;
import com.otilm.cp.soft.dao.repository.KeyDataRepository;
import com.otilm.cp.soft.dao.repository.TokenInstanceRepository;
import com.otilm.cp.soft.exception.KeyTypeNotListableException;
import com.otilm.cp.soft.testsupport.KeyImportFixtures;
import com.otilm.cp.soft.testsupport.KeyRequestFixtures;
import com.otilm.cp.soft.testsupport.TokenContextFixtures;
import com.otilm.cp.soft.util.KeyStoreUtil;
import com.otilm.cp.soft.util.PrivateKeyDescriptor;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.MockedStatic;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;

/**
 * A listed pair carries the handle and descriptors its creation returned, so the platform onboards it like a key it
 * created.
 */
@SpringBootTest
class KeyListingV2ControllerImplTest {

    private KeyV2ControllerImpl controller;

    private KeyDataRepository keyDataRepository;

    private TokenInstanceRepository tokenInstanceRepository;

    private TransactionTemplate transaction;

    @Autowired
    void setController(KeyV2ControllerImpl controller) {
        this.controller = controller;
    }

    @Autowired
    void setKeyDataRepository(KeyDataRepository keyDataRepository) {
        this.keyDataRepository = keyDataRepository;
    }

    @Autowired
    void setTokenInstanceRepository(TokenInstanceRepository tokenInstanceRepository) {
        this.tokenInstanceRepository = tokenInstanceRepository;
    }

    @Autowired
    void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transaction = new TransactionTemplate(transactionManager);
    }

    @Test
    void listsEachPairWithTheHandleAndDescriptorsItsCreationReturned() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list");
        KeyPairDataResponseV2Dto created = create(KeyRequestFixtures.rsaKeyPair(token, "only"));

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        assertEquals(1L, page.getTotalItems());
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.AVAILABLE, entry.getStatus());
        assertEquals("only", entry.getStorageName());
        ListedKeyPairV2Dto pair = (ListedKeyPairV2Dto) entry.getKey();
        assertEquals(created.getKeyPairMeta().toString(), pair.getKeyPairMeta().toString());
        assertSameDescriptors(created.getPrivateKeyData(), created.getPublicKeyData(), pair);
    }

    @Test
    void pagesThePairsInTheOrderOfTheirAliases() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-page");
        for (String alias : List.of("charlie", "alpha", "bravo")) {
            create(KeyRequestFixtures.rsaKeyPair(token, alias));
        }

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 1, 1));

        // then
        assertEquals(3L, page.getTotalItems());
        assertEquals(List.of("bravo"), page.getItems().stream().map(ListedKeyEntryV2Dto::getStorageName).toList());
    }

    /** Each half is a key of its own, so a pair can outlive its public half. */
    @Test
    void listsAPairWhosePublicHalfIsGoneWithoutPublicKeyData() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-lone");
        CreateKeyRequestV2Dto creation = KeyRequestFixtures
                .keyPair(token, "lone", List
                        .of(TokenContextFixtures
                                .string(KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM, KeyAlgorithm.ECDSA.getCode()),
                                TokenContextFixtures
                                        .string(EcdsaKeyAttributes.ATTRIBUTE_DATA_ECDSA_CURVE,
                                                EcdsaCurveName.secp256r1.name())));
        KeyPairDataResponseV2Dto created = create(creation);
        controller.destroyKey(destroyRequest(creation.getTokenAttributes(), created.getPublicKeyData().getKeyMeta()));

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.AVAILABLE, entry.getStatus());
        ListedKeyPairV2Dto pair = (ListedKeyPairV2Dto) entry.getKey();
        assertNull(pair.getPublicKeyData());
        assertEquals(created.getPrivateKeyData().getKeyMeta().toString(),
                pair.getPrivateKeyData().getKeyMeta().toString());
        assertArrayEquals(created.getPrivateKeyData().getKeyData().getAlgorithmIdentifier(),
                pair.getPrivateKeyData().getKeyData().getAlgorithmIdentifier());
    }

    /** A keystore reads an alias without regard to case. Two keys whose aliases differ only in case share one. */
    @Test
    void listsKeysSharingAnAliasAsUnaddressable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-shared");
        KeyPairDataResponseV2Dto shared = create(KeyRequestFixtures.rsaKeyPair(token, "shared"));
        KeyPairDataResponseV2Dto other = create(KeyRequestFixtures.rsaKeyPair(token, "other"));
        rename(other, "SHARED");

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        assertEquals(List.of(KeyEntryStatus.UNADDRESSABLE, KeyEntryStatus.UNADDRESSABLE),
                page.getItems().stream().map(ListedKeyEntryV2Dto::getStatus).toList());
        page.getItems().forEach(entry -> assertNotNull(entry.getDiagnostic()));
        page
                .getItems()
                .forEach(entry -> assertSamePrivateKeyDescriptor(shared.getPrivateKeyData().getKeyData(),
                        (PrivateKeyDataV2Dto) entry.getKeyData()));
    }

    /**
     * A pair stored before aliases were compared without regard to case loses its entry to its namesake's destruction.
     */
    @Test
    void listsAPairTheKeystoreHoldsNoKeyForAsUnreadable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-entry-gone");
        KeyData privateKey = half(create(KeyRequestFixtures.rsaKeyPair(token, "orphaned")), KeyType.PRIVATE_KEY);
        rewriteKeystore(privateKey, keyStore -> KeyStoreUtil.deleteAliasFromKeyStore(keyStore, "orphaned"));

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.UNREADABLE, entry.getStatus());
        assertEquals("The token holds no key under this alias.", entry.getDiagnostic());
        assertNull(entry.getKey());
    }

    /** Locating a token with a stored code loads its cached key material, which then answers the listing. */
    @Test
    void listsTheKeysOfATokenWithAStoredCodeWithoutOpeningItsKeystore() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-cached");
        create(KeyRequestFixtures.rsaKeyPair(token, "cached"));
        controller.listKeys(listRequest(token, 0, 10));

        try (MockedStatic<KeyStoreUtil> keystores = mockStatic(KeyStoreUtil.class, CALLS_REAL_METHODS)) {
            // when
            ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

            // then
            assertEquals(KeyEntryStatus.AVAILABLE, page.getItems().get(0).getStatus());
            keystores.verify(() -> KeyStoreUtil.loadKeystore(any(), any()), never());
        }
    }

    /** A token deactivated through the V1 interfaces has no code stored, so the request's code opens its keystore. */
    @Test
    void listsTheKeysOfATokenWithNoStoredCode() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-no-code");
        KeyData privateKey = half(create(KeyRequestFixtures.rsaKeyPair(token, "uncached")), KeyType.PRIVATE_KEY);
        forgetCode(privateKey);

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        assertEquals(KeyEntryStatus.AVAILABLE, page.getItems().get(0).getStatus());
    }

    /** The keystore folds only ASCII letters, so aliases that differ in any other case address a key each. */
    @Test
    void listsKeysWhoseAliasesDifferOnlyInNonAsciiCaseAsAvailable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-non-ascii");
        rename(create(KeyRequestFixtures.rsaKeyPair(token, "upper")), "\u00c9quipe");
        rename(create(KeyRequestFixtures.rsaKeyPair(token, "lower")), "\u00e9quipe");

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        assertEquals(List.of(KeyEntryStatus.AVAILABLE, KeyEntryStatus.AVAILABLE),
                page.getItems().stream().map(ListedKeyEntryV2Dto::getStatus).toList());
        for (ListedKeyEntryV2Dto listed : page.getItems()) {
            KeyResolutionV2Dto resolved = controller
                    .resolveKeys(resolveRequest(token, new KeyHandleV2Dto("0", listed.getKey().handle())))
                    .getResults()
                    .get(0);
            assertEquals(listed.getStorageName(), resolved.getStorageName());
        }
    }

    /** V1 creates post-quantum keys in parameter sets no platform signature algorithm names. */
    @Test
    void listsAKeyNoPlatformSignatureAlgorithmNamesAsUnsupported() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-unsupported");
        KeyPairDataResponseV2Dto created = create(KeyRequestFixtures.mldsaKeyPair(token, "prehashed"));
        signUnderNoPlatformAlgorithm(created);

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.UNSUPPORTED_TYPE, entry.getStatus());
        assertNotNull(entry.getDiagnostic());
        assertNull(entry.getKey());
        assertSamePrivateKeyDescriptor(created.getPrivateKeyData().getKeyData(),
                (PrivateKeyDataV2Dto) entry.getKeyData());
    }

    /** A row whose parameters cannot be read blocks only its own entry. */
    @Test
    void listsAKeyWhoseParametersCannotBeReadAsUnreadable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-unreadable-params");
        KeyPairDataResponseV2Dto created = create(KeyRequestFixtures.mldsaKeyPair(token, "broken"));
        create(KeyRequestFixtures.rsaKeyPair(token, "intact"));
        KeyData privateKey = half(created, KeyType.PRIVATE_KEY);
        HashMap<String, String> parameters = new HashMap<>(((CustomKeyValue) privateKey.getValue()).getValues());
        parameters.remove("prehash");
        CustomKeyValue withoutPrehash = new CustomKeyValue();
        withoutPrehash.setValues(parameters);
        privateKey.setValue(withoutPrehash);
        keyDataRepository.saveAndFlush(privateKey);

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        assertEquals(List.of(KeyEntryStatus.UNREADABLE, KeyEntryStatus.AVAILABLE),
                page.getItems().stream().map(ListedKeyEntryV2Dto::getStatus).toList());
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertNotNull(entry.getDiagnostic());
        assertSamePrivateKeyDescriptor(created.getPrivateKeyData().getKeyData(),
                (PrivateKeyDataV2Dto) entry.getKeyData());
    }

    @Test
    void listsAPairWhosePrivateKeyStoresNoParametersAsUnreadable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-no-parameters");
        KeyData privateKey = half(create(KeyRequestFixtures.rsaKeyPair(token, "bare")), KeyType.PRIVATE_KEY);
        privateKey.setFormat(KeyFormat.SPKI);
        privateKey.setValue(new SpkiKeyValue("AAAA"));
        keyDataRepository.saveAndFlush(privateKey);

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.UNREADABLE, entry.getStatus());
        assertEquals("The parameters stored for the private key cannot be read.", entry.getDiagnostic());
    }

    @Test
    void listsAPairWhosePublicKeyCannotBeReadAsUnreadable() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-unreadable");
        KeyPairDataResponseV2Dto created = create(KeyRequestFixtures.rsaKeyPair(token, "garbled"));
        KeyData publicKey = half(created, KeyType.PUBLIC_KEY);
        publicKey.setValue(new SpkiKeyValue("AAAA"));
        keyDataRepository.saveAndFlush(publicKey);

        // when
        ListKeysResponseV2Dto page = controller.listKeys(listRequest(token, 0, 10));

        // then
        ListedKeyEntryV2Dto entry = page.getItems().get(0);
        assertEquals(KeyEntryStatus.UNREADABLE, entry.getStatus());
        assertEquals("garbled", entry.getStorageName());
        assertNotNull(entry.getDiagnostic());
        PrivateKeyDataV2Dto keyData = (PrivateKeyDataV2Dto) entry.getKeyData();
        assertEquals(KeyAlgorithm.RSA, keyData.getAlgorithm());
        assertNull(keyData.getAlgorithmIdentifier());
    }

    @Test
    void resolvesAListedHandleToTheEntryTheListingReturned() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve");
        create(KeyRequestFixtures.rsaKeyPair(token, "resolved"));
        ListedKeyEntryV2Dto listed = controller.listKeys(listRequest(token, 0, 10)).getItems().get(0);

        // when
        ResolveKeysResponseV2Dto resolved = controller
                .resolveKeys(resolveRequest(token, new KeyHandleV2Dto("0", listed.getKey().handle())));

        // then
        KeyResolutionV2Dto result = resolved.getResults().get(0);
        assertEquals("0", result.getIdentifier());
        assertEquals(KeyEntryStatus.AVAILABLE, result.getStatus());
        assertEquals(listed.getKey().toString(), result.getKey().toString());
        ListedKeyPairV2Dto listedPair = (ListedKeyPairV2Dto) listed.getKey();
        assertSameDescriptors(listedPair.getPrivateKeyData(), listedPair.getPublicKeyData(),
                (ListedKeyPairV2Dto) result.getKey());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("com.otilm.cp.soft.testsupport.KeyRequestFixtures#everyKeyPairV2Creates")
    void reportsAGeneratedKeyAsTheValuesItWasCreatedWith(String parameterSet, List<RequestAttribute> parameters) {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-form");
        create(KeyRequestFixtures.keyPair(token, "described", parameters));
        List<RequestAttribute> requested = new ArrayList<>(parameters);
        requested.add(TokenContextFixtures.string(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS, "described"));

        // when
        KeyResolutionV2Dto result = resolveTheOnlyKey(token);

        // then
        assertEquals(dataByName(requested), dataByName(result.getCreateKeyAttributes()));
        Map<String, UUID> published = publishedCreateFormUuids(algorithmOf(parameters));
        for (RequestAttribute value : result.getCreateKeyAttributes()) {
            assertEquals(published.get(value.getName()), value.getUuid(), value.getName());
            assertEquals(AttributeVersion.V2, value.getVersion(), value.getName());
        }
    }

    @Test
    void reportsTheRealSizeOfAnImportedRsaKeyTheFormDoesNotOffer() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-import");
        assertNotNull(controller.importKey(KeyImportFixtures.rsaImport(token, 3072)).getBody());

        // when
        KeyResolutionV2Dto result = resolveTheOnlyKey(token);

        // then
        Map<String, Object> reported = dataByName(result.getCreateKeyAttributes());
        assertEquals(Set
                .of(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS, KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM,
                        RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE),
                reported.keySet());
        assertEquals(KeyAlgorithm.RSA.getCode(), reported.get(KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM));
        assertEquals(3072, reported.get(RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE));
        assertEquals("3072",
                soleItem(result.getCreateKeyAttributes(), RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE).getReference());
    }

    @Test
    void leavesOutAValueWhoseStoredDescriptorEntryCannotBeRead() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-unreadable-entry");
        KeyData privateKey = half(create(KeyRequestFixtures.mlkemKeyPair(token, "garbled")), KeyType.PRIVATE_KEY);
        HashMap<String, String> parameters = new HashMap<>(((CustomKeyValue) privateKey.getValue()).getValues());
        parameters.put(PrivateKeyDescriptor.SECURITY_CATEGORY, "three");
        CustomKeyValue garbled = new CustomKeyValue();
        garbled.setValues(parameters);
        privateKey.setValue(garbled);
        keyDataRepository.saveAndFlush(privateKey);

        // when
        KeyResolutionV2Dto result = resolveTheOnlyKey(token);

        // then
        assertEquals(KeyEntryStatus.AVAILABLE, result.getStatus());
        assertEquals(Set.of(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS, KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM),
                dataByName(result.getCreateKeyAttributes()).keySet());
    }

    @Test
    void statesTheContentTypeOfEachReportedValue() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-content-type");
        create(KeyRequestFixtures.rsaKeyPair(token, "typed"));

        // when
        KeyResolutionV2Dto result = resolveTheOnlyKey(token);

        // then
        Map<String, AttributeContentType> contentTypes = result
                .getCreateKeyAttributes()
                .stream()
                .collect(Collectors.toMap(RequestAttribute::getName, RequestAttribute::getContentType));
        assertEquals(
                Map
                        .of(KeyAttributes.ATTRIBUTE_DATA_KEY_ALIAS, AttributeContentType.STRING,
                                KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM, AttributeContentType.STRING,
                                RsaKeyAttributes.ATTRIBUTE_DATA_RSA_KEY_SIZE, AttributeContentType.INTEGER),
                contentTypes);
    }

    @Test
    void leavesTheExportableFlagOutOfTheReportedValues() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-exportable");
        CreateKeyRequestV2Dto request = KeyRequestFixtures.rsaKeyPair(token, "exportable");
        List<RequestAttribute> attributes = new ArrayList<>(request.getCreateKeyAttributes());
        attributes.add(KeyRequestFixtures.exportableIntent(true));
        request.setCreateKeyAttributes(attributes);
        create(request);

        // when
        KeyResolutionV2Dto result = resolveTheOnlyKey(token);

        // then
        assertFalse(dataByName(result.getCreateKeyAttributes()).containsKey(KeyExportableAttribute.NAME));
    }

    /** Each handle is answered on its own, so a handle this connector did not issue fails only its own result. */
    @Test
    void resolvesEveryHandleOfABatchUnderItsIdentifier() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-batch");
        create(KeyRequestFixtures.rsaKeyPair(token, "kept"));
        signUnderNoPlatformAlgorithm(create(KeyRequestFixtures.mldsaKeyPair(token, "prehashed")));
        ListedKeyEntryV2Dto listed = controller.listKeys(listRequest(token, 0, 10)).getItems().get(0);
        MetadataAttribute objectValued = KeyAttributes.buildAliasMetadata("kept");
        objectValued.setContent(List.of(new BaseAttributeContentV2<>("alias", new HashMap<>(Map.of("alias", "kept")))));
        MetadataAttribute twoValues = KeyAttributes.buildAliasMetadata("kept");
        twoValues.setContent(List.of(new StringAttributeContentV2("kept"), new StringAttributeContentV2("absent")));

        // when
        ResolveKeysResponseV2Dto resolved = controller
                .resolveKeys(resolveRequest(token, new KeyHandleV2Dto("available", listed.getKey().handle()),
                        new KeyHandleV2Dto("missing", List.of(KeyAttributes.buildAliasMetadata("absent"))),
                        new KeyHandleV2Dto("unsupported", List.of(KeyAttributes.buildAliasMetadata("prehashed"))),
                        new KeyHandleV2Dto("objectValued", List.of(objectValued)),
                        new KeyHandleV2Dto("repeated",
                                List
                                        .of(KeyAttributes.buildAliasMetadata("kept"),
                                                KeyAttributes.buildAliasMetadata("absent"))),
                        new KeyHandleV2Dto("twoValues", List.of(twoValues))));

        // then
        assertEquals(
                Map
                        .of("available", KeyEntryStatus.AVAILABLE, "missing", KeyEntryStatus.NOT_FOUND, "unsupported",
                                KeyEntryStatus.UNSUPPORTED_TYPE, "objectValued", KeyEntryStatus.INVALID_HANDLE,
                                "repeated", KeyEntryStatus.INVALID_HANDLE, "twoValues", KeyEntryStatus.INVALID_HANDLE),
                resolved
                        .getResults()
                        .stream()
                        .collect(Collectors.toMap(KeyResolutionV2Dto::getIdentifier, KeyResolutionV2Dto::getStatus)));
        assertEquals(Set.of("available"),
                resolved
                        .getResults()
                        .stream()
                        .filter(result -> result.getCreateKeyAttributes() != null)
                        .map(KeyResolutionV2Dto::getIdentifier)
                        .collect(Collectors.toSet()));
    }

    @Test
    void resolvesAnAliasTheTokenDoesNotHoldAsNotFound() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-missing");
        create(KeyRequestFixtures.rsaKeyPair(token, "present"));

        // when
        ResolveKeysResponseV2Dto resolved = controller
                .resolveKeys(resolveRequest(token,
                        new KeyHandleV2Dto("0", List.of(KeyAttributes.buildAliasMetadata("absent")))));

        // then
        assertEquals(KeyEntryStatus.NOT_FOUND, resolved.getResults().get(0).getStatus());
    }

    /** Version 1 creation accepts any alias, blank ones included. */
    @Test
    void resolvesAWhitespaceAliasToItsKey() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-blank");
        rename(create(KeyRequestFixtures.rsaKeyPair(token, "spaced")), "   ");

        // when
        ResolveKeysResponseV2Dto resolved = controller
                .resolveKeys(resolveRequest(token,
                        new KeyHandleV2Dto("0", List.of(KeyAttributes.buildAliasMetadata("   ")))));

        // then
        assertEquals(KeyEntryStatus.AVAILABLE, resolved.getResults().get(0).getStatus());
    }

    @Test
    void resolvesAHandleNamingNoAliasAsInvalid() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-resolve-invalid");
        KeyPairDataResponseV2Dto created = create(KeyRequestFixtures.rsaKeyPair(token, "keyed"));
        List<MetadataAttribute> withoutAlias = created
                .getPrivateKeyData()
                .getKeyMeta()
                .stream()
                .filter(item -> !KeyAttributes.ATTRIBUTE_META_KEY_ALIAS.equals(item.getName()))
                .toList();

        // when
        ResolveKeysResponseV2Dto resolved = controller
                .resolveKeys(resolveRequest(token, new KeyHandleV2Dto("0", withoutAlias)));

        // then
        assertEquals(KeyEntryStatus.INVALID_HANDLE, resolved.getResults().get(0).getStatus());
    }

    @Test
    void refusesToListOrResolveSecretKeys() {
        // given
        String token = TokenContextFixtures.uniqueName("v2-list-secret");
        ListKeysRequestV2Dto listRequest = listRequest(token, 0, 10);
        listRequest.setKeyRequestType(KeyRequestType.SECRET);
        ResolveKeysRequestV2Dto resolveRequest = resolveRequest(token,
                new KeyHandleV2Dto("0", List.of(KeyAttributes.buildAliasMetadata("any"))));
        resolveRequest.setKeyRequestType(KeyRequestType.SECRET);

        // when
        // then
        assertThrows(KeyTypeNotListableException.class, () -> controller.listKeys(listRequest));
        assertThrows(KeyTypeNotListableException.class, () -> controller.resolveKeys(resolveRequest));
    }

    private static void assertSameDescriptors(PrivateKeyDataResponseV2Dto expectedPrivate,
            PublicKeyDataResponseV2Dto expectedPublic, ListedKeyPairV2Dto actual) {
        assertEquals(expectedPrivate.getKeyMeta().toString(), actual.getPrivateKeyData().getKeyMeta().toString());
        assertSamePrivateKeyDescriptor(expectedPrivate.getKeyData(), actual.getPrivateKeyData().getKeyData());
        assertEquals(expectedPublic.getKeyMeta().toString(), actual.getPublicKeyData().getKeyMeta().toString());
        assertEquals(expectedPublic.getKeyData().getAlgorithm(), actual.getPublicKeyData().getKeyData().getAlgorithm());
        assertArrayEquals(expectedPublic.getKeyData().getPublicKeySpki(),
                actual.getPublicKeyData().getKeyData().getPublicKeySpki());
    }

    private static void assertSamePrivateKeyDescriptor(PrivateKeyDataV2Dto expected, PrivateKeyDataV2Dto actual) {
        assertEquals(expected.getAlgorithm(), actual.getAlgorithm());
        assertEquals(expected.getLength(), actual.getLength());
        assertArrayEquals(expected.getAlgorithmIdentifier(), actual.getAlgorithmIdentifier());
    }

    private KeyResolutionV2Dto resolveTheOnlyKey(String token) {
        ListedKeyEntryV2Dto listed = controller.listKeys(listRequest(token, 0, 10)).getItems().get(0);
        return controller
                .resolveKeys(resolveRequest(token, new KeyHandleV2Dto("0", listed.getKey().handle())))
                .getResults()
                .get(0);
    }

    private static Map<String, Object> dataByName(List<RequestAttribute> values) {
        return values.stream().collect(Collectors.toMap(RequestAttribute::getName, value -> soleItem(value).getData()));
    }

    private static BaseAttributeContentV2<?> soleItem(List<RequestAttribute> values, String name) {
        return soleItem(values.stream().filter(value -> name.equals(value.getName())).findFirst().orElseThrow());
    }

    private static BaseAttributeContentV2<?> soleItem(RequestAttribute value) {
        return (BaseAttributeContentV2<?>) value.<List<?>>getContent().get(0);
    }

    private static KeyAlgorithm algorithmOf(List<RequestAttribute> parameters) {
        return KeyAlgorithm.findByCode((String) dataByName(parameters).get(KeyAttributes.ATTRIBUTE_DATA_KEY_ALGORITHM));
    }

    private static Map<String, UUID> publishedCreateFormUuids(KeyAlgorithm algorithm) {
        List<BaseAttribute> form = new ArrayList<>(KeySpecV2Attributes.forAlgorithm(algorithm));
        form.add(KeyAttributes.buildDataKeyAlias());
        form.add(KeyAttributes.buildDataKeyAlgorithmSelect());
        return form
                .stream()
                .collect(Collectors.toMap(BaseAttribute::getName, definition -> UUID.fromString(definition.getUuid())));
    }

    private KeyPairDataResponseV2Dto create(CreateKeyRequestV2Dto request) {
        KeyPairDataResponseV2Dto created = (KeyPairDataResponseV2Dto) controller.createKey(request).getBody();
        assertNotNull(created);
        return created;
    }

    /** V1 creates prehashed ML-DSA keys, which V2 lists as unsupported. */
    private void signUnderNoPlatformAlgorithm(KeyPairDataResponseV2Dto created) {
        KeyData privateKey = half(created, KeyType.PRIVATE_KEY);
        HashMap<String, String> parameters = new HashMap<>(((CustomKeyValue) privateKey.getValue()).getValues());
        parameters.put("prehash", "true");
        CustomKeyValue prehashed = new CustomKeyValue();
        prehashed.setValues(parameters);
        privateKey.setValue(prehashed);
        keyDataRepository.saveAndFlush(privateKey);
    }

    private KeyData half(KeyPairDataResponseV2Dto created, KeyType type) {
        List<MetadataAttribute> keyMeta = type == KeyType.PRIVATE_KEY
                ? created.getPrivateKeyData().getKeyMeta()
                : created.getPublicKeyData().getKeyMeta();
        String reference = AttributeDefinitionUtils
                .getSingleItemAttributeContentValue(KeyAttributes.ATTRIBUTE_META_KEY_REFERENCE, keyMeta,
                        StringAttributeContentV2.class)
                .getData();
        return keyDataRepository.findByUuid(UUID.fromString(reference)).orElseThrow();
    }

    /** Moves the pair's keystore entry along with its rows, as a pair stored under that alias would be held. */
    private void rename(KeyPairDataResponseV2Dto created, String alias) {
        KeyData privateKey = half(created, KeyType.PRIVATE_KEY);
        rewriteKeystore(privateKey, keyStore -> moveEntry(keyStore, privateKey.getName(), alias));
        for (KeyType type : List.of(KeyType.PRIVATE_KEY, KeyType.PUBLIC_KEY)) {
            KeyData key = half(created, type);
            key.setName(alias);
            keyDataRepository.saveAndFlush(key);
        }
    }

    private void forgetCode(KeyData key) {
        transaction.executeWithoutResult(status -> {
            TokenInstance token = tokenInstanceRepository.findByUuid(key.getTokenInstanceUuid()).orElseThrow();
            token.setCode(null);
        });
    }

    private void rewriteKeystore(KeyData key, Consumer<KeyStore> change) {
        transaction.executeWithoutResult(status -> {
            TokenInstance token = tokenInstanceRepository.findByUuid(key.getTokenInstanceUuid()).orElseThrow();
            KeyStore keyStore = KeyStoreUtil.loadKeystore(token.getData(), TokenContextFixtures.CODE);
            change.accept(keyStore);
            token.setData(KeyStoreUtil.saveKeystore(keyStore, TokenContextFixtures.CODE));
        });
    }

    private static void moveEntry(KeyStore keyStore, String from, String to) {
        char[] code = TokenContextFixtures.CODE.toCharArray();
        try {
            KeyStore.Entry entry = keyStore.getEntry(from, new KeyStore.PasswordProtection(code));
            keyStore.deleteEntry(from);
            keyStore.setEntry(to, entry, new KeyStore.PasswordProtection(code));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ListKeysRequestV2Dto listRequest(String token, int offset, int limit) {
        ListKeysRequestV2Dto request = new ListKeysRequestV2Dto();
        request.setTokenAttributes(TokenContextFixtures.newToken(token));
        request.setTokenProfileAttributes(List.of());
        request.setKeyRequestType(KeyRequestType.KEY_PAIR);
        request.setOffset(offset);
        request.setLimit(limit);
        return request;
    }

    private static ResolveKeysRequestV2Dto resolveRequest(String token, KeyHandleV2Dto... handles) {
        ResolveKeysRequestV2Dto request = new ResolveKeysRequestV2Dto();
        request.setTokenAttributes(TokenContextFixtures.newToken(token));
        request.setTokenProfileAttributes(List.of());
        request.setKeyRequestType(KeyRequestType.KEY_PAIR);
        request.setKeys(List.of(handles));
        return request;
    }

    private static DestroyKeyRequestV2Dto destroyRequest(List<RequestAttribute> tokenAttributes,
            List<MetadataAttribute> keyMeta) {
        DestroyKeyRequestV2Dto request = new DestroyKeyRequestV2Dto();
        request.setTokenAttributes(tokenAttributes);
        request.setTokenProfileAttributes(List.of());
        request.setKeyMeta(keyMeta);
        request.setExecutionMode(OperationExecutionMode.SYNCHRONOUS);
        return request;
    }
}
