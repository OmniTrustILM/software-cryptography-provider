package com.otilm.cp.soft.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceDto;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceRequestDto;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceStatusDto;
import com.otilm.cp.soft.attribute.TokenInstanceActivationAttributes;
import com.otilm.cp.soft.attribute.TokenInstanceAttributes;
import com.otilm.cp.soft.dao.entity.TokenInstance;
import com.otilm.cp.soft.dao.repository.TokenInstanceRepository;
import com.otilm.cp.soft.exception.TokenInstanceException;
import com.otilm.cp.soft.service.KeyStoreCacheService;
import com.otilm.cp.soft.service.TokenInstanceService;
import com.otilm.cp.soft.util.AttributeValue;
import com.otilm.cp.soft.util.KeyStoreUtil;
import com.otilm.cp.soft.util.TokenMetadataUtil;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
@Transactional
public class TokenInstanceServiceImpl implements TokenInstanceService {

    private static final Logger logger = LoggerFactory.getLogger(TokenInstanceServiceImpl.class);

    private static final String NEW_TOKEN = "new";
    private static final String EXISTING_TOKEN = "existing";

    private TokenInstanceRepository tokenInstanceRepository;
    private KeyStoreCacheService keyStoreCacheService;
    private EntityManager entityManager;

    @Value("${token.deleteOnRemove}")
    private boolean deleteOnRemove;

    @Override
    public List<TokenInstanceDto> listTokenInstances() {
        List<TokenInstance> tokens;
        tokens = tokenInstanceRepository.findAll();
        if (!tokens.isEmpty()) {
            return tokens.stream().map(TokenInstance::mapToDto).toList();
        }
        return null;
    }

    @Override
    public TokenInstanceDto getTokenInstance(UUID uuid) throws NotFoundException {
        return tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid))
                .mapToDto();
    }

    @Override
    public TokenInstance getTokenInstanceEntity(UUID uuid) throws NotFoundException {
        return tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));
    }

    @Override
    public void advanceVersion(UUID uuid) throws NotFoundException {
        TokenInstance token = tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));
        entityManager.lock(token, LockModeType.OPTIMISTIC_FORCE_INCREMENT);
    }

    @Override
    public TokenInstanceDto createTokenInstance(TokenInstanceRequestDto request) throws AlreadyExistException {
        final String action = action(request.getAttributes());

        if (action.equals(NEW_TOKEN)) {
            final String tokenName = newTokenName(request.getAttributes());

            if (tokenInstanceRepository.findByName(tokenName).isPresent()) {
                throw new AlreadyExistException(TokenInstance.class, request.getName());
            }

            final String tokenCode = requiredCode(TokenInstanceAttributes.ATTRIBUTE_DATA_TOKEN_CODE,
                    request.getAttributes());

            byte[] tokenData = KeyStoreUtil.createNewKeystore("PKCS12", tokenCode);

            TokenInstance instance = new TokenInstance();
            instance.setUuid(UUID.randomUUID().toString());
            instance.setName(tokenName);
            instance.setCode(tokenCode);
            instance.setData(tokenData);

            List<MetadataAttribute> attributes = new ArrayList<>();
            attributes.add(TokenMetadataUtil.nameMetadata(tokenName));

            instance.setMetadata(attributes);

            tokenInstanceRepository.save(instance);

            return instance.mapToDto();
        } else if (action.equals(EXISTING_TOKEN)) {
            final UUID tokenUuid = selectedToken(request.getAttributes());

            TokenInstance tokenInstance = tokenInstanceRepository
                    .findByUuid(tokenUuid)
                    .orElseThrow(() -> new TokenInstanceException("Token " + tokenUuid + " not found"));

            // try to activate token using provided code
            final String tokenCode = requiredCode(TokenInstanceAttributes.ATTRIBUTE_DATA_TOKEN_CODE,
                    request.getAttributes());
            try {
                KeyStoreUtil.loadKeystore(tokenInstance.getData(), tokenCode);
            } catch (IllegalStateException e) {
                logger.debug("Token activation failed", e);
                throw new TokenInstanceException(
                        "Cannot activate token " + tokenInstance.getName() + ": " + e.getMessage());
            }

            return tokenInstance.mapToDto();
        } else {
            throw unknownAction(action);
        }
    }

    @Override
    public void requireTokenAddress(List<RequestAttribute> attributes) {
        String action = action(attributes);
        if (action.equals(NEW_TOKEN)) {
            newTokenName(attributes);
        } else if (action.equals(EXISTING_TOKEN)) {
            selectedToken(attributes);
        } else {
            throw unknownAction(action);
        }
    }

    private static String action(List<RequestAttribute> attributes) {
        return requiredString(TokenInstanceAttributes.ATTRIBUTE_DATA_CREATE_TOKEN_ACTION, attributes,
                "The request does not say whether to create a new token or select an existing one");
    }

    private static String newTokenName(List<RequestAttribute> attributes) {
        return requiredString(TokenInstanceAttributes.ATTRIBUTE_DATA_NEW_TOKEN_NAME, attributes,
                "The request does not name the token to create");
    }

    private static TokenInstanceException unknownAction(String action) {
        return new TokenInstanceException("Unknown operation to create Token: " + action);
    }

    private static UUID selectedToken(List<RequestAttribute> attributes) {
        String selected = requiredString(TokenInstanceAttributes.ATTRIBUTE_DATA_SELECT_EXISTING_TOKEN, attributes,
                "The request does not select the token to use");
        try {
            return UUID.fromString(selected);
        } catch (IllegalArgumentException e) {
            throw new TokenInstanceException("The selected token is not identified by a UUID");
        }
    }

    /**
     * Text a request has to state. A request missing it is answered by naming the attribute, since that is what the
     * caller has to add, rather than by failing on the absent value further in.
     */
    private static String requiredString(String attributeName, List<RequestAttribute> attributes, String whenMissing) {
        String stated = AttributeValue.string(attributeName, attributes);
        if (stated == null) {
            throw new TokenInstanceException(whenMissing + " (" + attributeName + ")");
        }
        return stated;
    }

    /**
     * The code that opens a token, which a request has to carry: a keystore can be neither made nor opened without one,
     * and a request that states none is a request this connector cannot act on. Creation and activation name the
     * attribute it arrives in differently.
     */
    private static String requiredCode(String attributeName, List<RequestAttribute> attributes) {
        String code = AttributeValue.secret(attributeName, attributes);
        if (code == null) {
            throw new TokenInstanceException("The request does not carry the code that opens the token");
        }
        return code;
    }

    @Override
    public void removeTokenInstance(UUID uuid) throws NotFoundException {
        TokenInstance token = tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));

        if (deleteOnRemove) {
            logger.debug("Removing token instance from database: {}", token);
            tokenInstanceRepository.delete(token);
        } else {
            logger.debug("Delete is disabled, keeping the token instance {} in database", token);
        }
        keyStoreCacheService.evictAfterCommit(uuid);
    }

    @Override
    public TokenInstanceStatusDto getTokenInstanceStatus(UUID uuid) throws NotFoundException {
        TokenInstance token = tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));

        TokenInstanceStatusDto status = new TokenInstanceStatusDto();

        if (token.getCode() != null) {
            status.setStatus(TokenInstanceStatus.ACTIVATED);
        } else {
            status.setStatus(TokenInstanceStatus.DEACTIVATED);
        }

        return status;
    }

    @Override
    public void activateTokenInstance(UUID uuid, List<RequestAttribute> attributes)
            throws NotFoundException, TokenInstanceException {
        TokenInstance token = tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));

        // if the activation code is present, we assume it is correct, not checking the activation of the Token
        if (token.getCode() != null) {
            throw new TokenInstanceException("Token instance already activated");
        } else {
            final String tokenCode = requiredCode(TokenInstanceActivationAttributes.ATTRIBUTE_DATA_ACTIVATION_CODE,
                    attributes);
            try {
                KeyStoreUtil.loadKeystore(token.getData(), tokenCode);
            } catch (IllegalStateException e) {
                logger.debug("Token activation failed", e);
                throw new TokenInstanceException("Cannot activate token " + token.getName() + ": " + e.getMessage());
            }

            token.setCode(tokenCode);

            tokenInstanceRepository.save(token);
            keyStoreCacheService.evictAfterCommit(uuid);
        }
    }

    @Override
    public void deactivateTokenInstance(UUID uuid) throws NotFoundException, TokenInstanceException {
        TokenInstance token = tokenInstanceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(TokenInstance.class, uuid));

        if (token.getCode() == null) {
            throw new TokenInstanceException("Token instance already deactivated");
        } else {
            token.setCode(null);
            tokenInstanceRepository.save(token);
            keyStoreCacheService.evictAfterCommit(uuid);
        }
    }

    @Override
    public boolean containsTokens() {
        return listTokenInstances() != null;
    }

    @Override
    public void saveTokenInstance(TokenInstance tokenInstance) {
        tokenInstanceRepository.save(tokenInstance);
        keyStoreCacheService.evictAfterCommit(tokenInstance.getUuid());
    }

    @Autowired
    public void setTokenInstanceRepository(TokenInstanceRepository tokenInstanceRepository) {
        this.tokenInstanceRepository = tokenInstanceRepository;
    }

    @Autowired
    public void setKeyStoreCacheService(KeyStoreCacheService keyStoreCacheService) {
        this.keyStoreCacheService = keyStoreCacheService;
    }

    @PersistenceContext
    public void setEntityManager(EntityManager entityManager) {
        this.entityManager = entityManager;
    }
}
