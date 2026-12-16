package com.otilm.cp.soft.api;

import com.otilm.cp.soft.service.TokenInstanceService;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.mockito.Mockito.doReturn;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A v1 create request that leaves out what it addresses is refused naming the attribute. The store is reported empty,
 * because only the definitions offered for a first token require these attributes, and validating against them would
 * otherwise answer 422 by the attribute's label.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TokenInstanceCreateWireTest {

    private static final String CODE = """
            {"name":"data_tokenCode","content":[{"reference":"data_tokenCode",
              "data":{"secret":"00000000","protectionLevel":null}}],"version":"v2"}""";

    private MockMvc mockMvc;

    @MockitoSpyBean
    private TokenInstanceService tokenInstanceService;

    @Autowired
    void setMockMvc(MockMvc mockMvc) {
        this.mockMvc = mockMvc;
    }

    @BeforeEach
    void reportAnEmptyStore() {
        doReturn(null).when(tokenInstanceService).listTokenInstances();
    }

    private static Stream<Arguments> incompleteRequests() {
        return Stream
                .of(Arguments
                        .of("data_createTokenAction",
                                "[%s,%s]".formatted(string("data_newTokenName", "wireNoAction"), CODE)),
                        Arguments
                                .of("data_newTokenName",
                                        "[%s,%s]".formatted(string("data_createTokenAction", "new"), CODE)),
                        Arguments
                                .of("data_existingToken",
                                        "[%s,%s]".formatted(string("data_createTokenAction", "existing"), CODE)));
    }

    @ParameterizedTest(name = "without {0}")
    @MethodSource("incompleteRequests")
    void refusesAnIncompleteCreateRequestNamingTheAttribute(String missing, String attributes) throws Exception {
        // given
        String body = """
                {"name":"wireIncomplete","kind":"SOFT","attributes":%s}""".formatted(attributes);

        // when
        // then
        mockMvc
                .perform(post("/v1/cryptographyProvider/tokens").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value(701))
                .andExpect(jsonPath("$.errors[0].error", containsString(missing)));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"""
            {"name":"wireNoAttributes","kind":"SOFT"}""", """
            {"name":"wireNullAttributes","kind":"SOFT","attributes":null}"""})
    void refusesACreateRequestWithoutAttributesNamingTheAction(String body) throws Exception {
        // when
        // then
        mockMvc
                .perform(post("/v1/cryptographyProvider/tokens").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value(701))
                .andExpect(jsonPath("$.errors[0].error", containsString("data_createTokenAction")));
    }

    @Test
    void leavesAnActionOfTheWrongTypeToTheDefinitionsValidation() throws Exception {
        // given
        String action = """
                {"name":"data_createTokenAction","content":[{"reference":"new","data":{"value":"new"}}],"version":"v2"}""";
        String body = """
                {"name":"wireWrongType","kind":"SOFT","attributes":[%s,%s,%s]}"""
                .formatted(action, string("data_newTokenName", "wireWrongType"), CODE);

        // when
        // then
        mockMvc
                .perform(post("/v1/cryptographyProvider/tokens").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$", hasItem(containsString("Wrong type of value for attribute Token Action"))));
    }

    private static String string(String name, String value) {
        return """
                {"name":"%s","content":[{"reference":"%s","data":"%s"}],"version":"v2"}"""
                .formatted(name, value, value);
    }
}
