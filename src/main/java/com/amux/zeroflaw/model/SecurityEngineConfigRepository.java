package com.amux.zeroflaw.model;

import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface SecurityEngineConfigRepository extends MongoRepository<SecurityEngineConfig, String> {
    Optional<SecurityEngineConfig> findByEngineCode(String engineCode);
}
