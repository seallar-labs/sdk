package com.seallar.examples.pilot;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.seallar.sdk.ApprovalSignature;
import com.seallar.sdk.ApprovedWithdrawal;
import com.seallar.sdk.WithdrawalIntent;

final class PilotFiles {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private PilotFiles() {}

    static String readText(Path path, int limit) throws IOException {
        String text = new String(readBytes(path, limit), StandardCharsets.UTF_8);
        if (text.endsWith("\r\n")) {
            return text.substring(0, text.length() - 2);
        }
        if (text.endsWith("\n")) {
            return text.substring(0, text.length() - 1);
        }
        return text;
    }

    static ApprovedWithdrawal readApproval(WithdrawalIntent intent, Path path) throws IOException {
        JsonNode approval = JSON.readTree(readBytes(path, 540_000));
        if (approval == null || !approval.isObject() || approval.size() != 2 || !approval.path("expires_at").isIntegralNumber()
                || !approval.path("expires_at").canConvertToLong() || !approval.path("signatures").isArray()) {
            throw new IllegalArgumentException("Invalid approval proof file");
        }
        var signatures = new ArrayList<ApprovalSignature>();
        for (JsonNode item : approval.path("signatures")) {
            if (!item.isObject() || item.size() != 2 || !item.path("approver_id").isTextual()
                    || !item.path("signature").isTextual()) {
                throw new IllegalArgumentException("Invalid approval signature");
            }
            signatures.add(new ApprovalSignature(item.path("approver_id").textValue(), item.path("signature").textValue()));
        }
        return ApprovedWithdrawal.of(intent, approval.path("expires_at").longValue(), signatures);
    }

    private static byte[] readBytes(Path path, int limit) throws IOException {
        try (var input = Files.newInputStream(path)) {
            byte[] data = input.readNBytes(limit + 1);
            if (data.length > limit) {
                throw new IOException("Pilot input exceeds the size limit");
            }
            return data;
        }
    }
}
