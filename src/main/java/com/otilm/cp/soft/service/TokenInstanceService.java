package com.otilm.cp.soft.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceDto;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceRequestDto;
import com.otilm.api.model.connector.cryptography.token.TokenInstanceStatusDto;
import com.otilm.cp.soft.dao.entity.TokenInstance;

import java.util.List;
import java.util.UUID;

public interface TokenInstanceService {

    List<TokenInstanceDto> listTokenInstances();

    TokenInstanceDto getTokenInstance(UUID uuid) throws NotFoundException;

    TokenInstance getTokenInstanceEntity(UUID uuid) throws NotFoundException;

    TokenInstanceDto createTokenInstance(TokenInstanceRequestDto request) throws AlreadyExistException;

    /**
     * Refuses a create request that does not state whether it creates or selects a token, or leaves out the name or
     * selection that its action needs. The refusal names the attribute, which the definitions' validation answers only
     * by its label and only while no token exists, so this runs first.
     */
    void requireTokenAddress(List<RequestAttribute> attributes);

    void removeTokenInstance(UUID uuid) throws NotFoundException;

    TokenInstanceStatusDto getTokenInstanceStatus(UUID uuid) throws NotFoundException;

    void activateTokenInstance(UUID uuid, List<RequestAttribute> attributes) throws NotFoundException;

    void deactivateTokenInstance(UUID uuid) throws NotFoundException;

    boolean containsTokens();

    void saveTokenInstance(TokenInstance tokenInstance);

    /**
     * Moves the token's version when the transaction commits. A process holding material of the older version then
     * extracts it again.
     */
    void advanceVersion(UUID uuid) throws NotFoundException;

}
