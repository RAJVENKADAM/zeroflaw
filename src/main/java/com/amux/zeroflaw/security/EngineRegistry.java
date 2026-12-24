package com.amux.zeroflaw.security;

import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class EngineRegistry {
    private final Map<String, SecurityEngine> engines = new ConcurrentHashMap<>();

    public EngineRegistry(Collection<SecurityEngine> engines) {
        engines.forEach(engine -> this.engines.put(engine.engineId(), engine));
    }

    public Optional<SecurityEngine> get(String engineId) {
        return Optional.ofNullable(engines.get(engineId));
    }

    public List<SecurityEngine> all() {
        return List.copyOf(engines.values());
    }
}
