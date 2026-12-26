package com.amux.zeroflaw;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ZeroFlawApplication {
    public static void main(String[] args) {
        SpringApplication.run(ZeroFlawApplication.class, args);
    }
}
