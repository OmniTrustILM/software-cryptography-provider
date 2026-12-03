package com.otilm.cp.soft.collection;

import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;

import java.util.List;
import java.util.stream.Stream;

public enum SLHDSASignatureMode {

    FAST("f"),
    SMALL("s");

    private final String parameterName;

    SLHDSASignatureMode(String parameterName) {
        this.parameterName = parameterName;
    }

    public String getParameterName() {
        return parameterName;
    }

    public static List<BaseAttributeContentV2<?>> asStringAttributeContentList() {
        return Stream.of(values()).<BaseAttributeContentV2<?>>map(SLHDSASignatureMode::toAttributeContent).toList();
    }

    /** The form option for this constant. A reported value repeats it. */
    public StringAttributeContentV2 toAttributeContent() {
        return new StringAttributeContentV2(name());
    }
}
