package com.bluestaq.audit;

import java.math.BigInteger;
import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;

record AuditEvent(String eventId, Kind kind, String serviceName, String userId, String datasetId,
                  String providerId, Instant occurredAt, BigInteger recordCount) {

    enum Kind { ACCESS, INGEST }

    static AuditEvent fromJson(JsonNode body) {
        if (!body.isObject()) {
            throw badRequest("The request body must be an event object");
        }

        Kind kind = switch (requiredText(body, "kind")) {
            case "ACCESS" -> Kind.ACCESS;
            case "INGEST" -> Kind.INGEST;
            default -> throw badRequest("kind must be ACCESS or INGEST");
        };
        JsonNode count = body.path("recordCount");
        if (!count.isIntegralNumber() || count.bigIntegerValue().signum() < 0) {
            throw badRequest("recordCount must be a nonnegative integer");
        }
        String providerId = kind == Kind.INGEST || body.hasNonNull("providerId")
                ? requiredText(body, "providerId") : null;

        return new AuditEvent(requiredText(body, "eventId"), kind, requiredText(body, "serviceName"),
                requiredText(body, "userId"), requiredText(body, "datasetId"), providerId,
                OccurrenceTime.parse(requiredText(body, "occurredAt"), "occurredAt"), count.bigIntegerValue());
    }

    static String requireNonBlank(String value, String field) {
        if (value.isBlank() || value.indexOf(0) >= 0) {
            throw badRequest(field + " must be a nonempty string without null characters");
        }
        return value;
    }

    private static String requiredText(JsonNode body, String field) {
        JsonNode value = body.path(field);
        if (!value.isString()) {
            throw badRequest(field + " must be a nonempty string");
        }
        return requireNonBlank(value.stringValue(), field);
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
