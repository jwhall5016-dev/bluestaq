package com.bluestaq.audit;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

final class OccurrenceTime {
    private OccurrenceTime() {
    }

    static Instant parse(String value, String field) {
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    field + " must be an ISO8601 timestamp with an offset");
        }
    }

    // Store exact epoch seconds so PostgreSQL's microsecond timestamp precision cannot alter a boundary or replay.
    static BigDecimal toEpochSeconds(Instant value) {
        return BigDecimal.valueOf(value.getEpochSecond()).add(BigDecimal.valueOf(value.getNano(), 9));
    }

    static Instant fromEpochSeconds(BigDecimal value) {
        BigDecimal wholeSeconds = value.setScale(0, RoundingMode.FLOOR);
        return Instant.ofEpochSecond(wholeSeconds.longValueExact(),
                value.subtract(wholeSeconds).movePointRight(9).longValueExact());
    }
}
