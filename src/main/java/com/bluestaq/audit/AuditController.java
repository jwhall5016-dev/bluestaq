package com.bluestaq.audit;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;

import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping("/v1/audit")
class AuditController {
    private final AuditEventRepository events;

    AuditController(AuditEventRepository events) {
        this.events = events;
    }

    @PostMapping("/events")
    ResponseEntity<Void> accept(@AuthenticationPrincipal Jwt jwt, @RequestBody JsonNode body) {
        var result = events.accept(jwt.getClaimAsString("tenantId"), jwt.getSubject(), AuditEvent.fromJson(body));
        return switch (result) {
            case CREATED -> ResponseEntity.status(HttpStatus.CREATED).build();
            case REPLAY -> ResponseEntity.noContent().build();
            case CONFLICT -> throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "eventId was already used for different event data");
        };
    }

    @GetMapping("/access")
    AccessResult access(@AuthenticationPrincipal Jwt jwt, @RequestParam String datasetId,
                        @RequestParam String from, @RequestParam String to,
                        @RequestParam(required = false) String userId,
                        @RequestParam(required = false) String serviceName) {
        var filters = filters(from, to, datasetId, null, userId, serviceName);
        var entries = events.access(jwt.getClaimAsString("tenantId"), filters);
        BigInteger total = entries.stream().map(AuditEventRepository.AccessEntry::recordCount)
                .reduce(BigInteger.ZERO, BigInteger::add);
        return new AccessResult(entries, total);
    }

    @GetMapping("/ingest-counts")
    List<AuditEventRepository.IngestTotal> ingestCounts(@AuthenticationPrincipal Jwt jwt,
                                                      @RequestParam String from, @RequestParam String to,
                                                      @RequestParam(required = false) String datasetId,
                                                      @RequestParam(required = false) String providerId,
                                                      @RequestParam(required = false) String userId,
                                                      @RequestParam(required = false) String serviceName) {
        return events.ingestCounts(jwt.getClaimAsString("tenantId"),
                filters(from, to, datasetId, providerId, userId, serviceName));
    }

    @ExceptionHandler({TransientDataAccessException.class, RecoverableDataAccessException.class,
            DataAccessResourceFailureException.class})
    ProblemDetail storageUnavailable() {
        return ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE, "Audit storage is temporarily unavailable");
    }

    private static AuditEventRepository.Filters filters(String from, String to, String datasetId,
                                                       String providerId, String userId, String serviceName) {
        Instant start = OccurrenceTime.parse(from, "from");
        Instant end = OccurrenceTime.parse(to, "to");
        if (!start.isBefore(end)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "from must be before to");
        }
        return new AuditEventRepository.Filters(start, end, optionalFilter(datasetId, "datasetId"),
                optionalFilter(providerId, "providerId"), optionalFilter(userId, "userId"),
                optionalFilter(serviceName, "serviceName"));
    }

    private static String optionalFilter(String value, String field) {
        return value == null ? null : AuditEvent.requireNonBlank(value, field);
    }

    record AccessResult(List<AuditEventRepository.AccessEntry> events, BigInteger totalRecordCount) {
    }
}
