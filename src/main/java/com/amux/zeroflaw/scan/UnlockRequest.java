package com.amux.zeroflaw.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UnlockRequest(
        @NotBlank @Size(max = 5_242_880) String sourceCode,
        String language,
        String fileName
) {
}
