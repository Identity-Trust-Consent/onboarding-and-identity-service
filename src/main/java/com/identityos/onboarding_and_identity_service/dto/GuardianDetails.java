package com.identityos.onboarding_and_identity_service.dto;

public record GuardianDetails(String name, String email, String contactNo, String aadhaarNo,
        String minorAadhaarNo, String uploadedDoc, String dob, String relationWithMinor) {}
