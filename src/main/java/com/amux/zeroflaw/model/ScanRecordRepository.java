package com.amux.zeroflaw.model;

import org.springframework.data.mongodb.repository.MongoRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

public interface ScanRecordRepository extends MongoRepository<ScanRecord, String> {
    Page<ScanRecord> findByUserId(String userId, Pageable pageable);
}
