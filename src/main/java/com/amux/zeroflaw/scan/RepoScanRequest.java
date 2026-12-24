package com.amux.zeroflaw.scan;

import jakarta.validation.constraints.NotBlank;

public record RepoScanRequest(@NotBlank String repoUrl, String branch, boolean useConnectedGithub) {
}
