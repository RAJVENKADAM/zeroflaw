package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.ScanRecord;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ValidateRequest(
        @NotBlank @Size(max = 5_242_880) String sourceCode,
        String language,
        String fileName,
        ScanRecord.InputType inputType
) {
}
