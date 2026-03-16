package com.jwtAuth.JWT_AuthSystem.service;

import com.jwtAuth.JWT_AuthSystem.config.PasswordConfig;
import com.jwtAuth.JWT_AuthSystem.dto.LoginRequest;
import com.jwtAuth.JWT_AuthSystem.dto.LoginResponse;
import com.jwtAuth.JWT_AuthSystem.dto.RegisterRequest;
import com.jwtAuth.JWT_AuthSystem.dto.RegisterResponse;
import com.jwtAuth.JWT_AuthSystem.entity.User;
import com.jwtAuth.JWT_AuthSystem.enums.Role;
import com.jwtAuth.JWT_AuthSystem.repository.UserRepository;
import com.jwtAuth.JWT_AuthSystem.security.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    @Autowired
    UserRepository userRepository;

    @Autowired
    PasswordConfig passwordConfig;

    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    JwtService jwtService;

    @Autowired
    RefreshTokenService refreshTokenService;


    //Function to Register All User as Normal Users Not Admins
    public RegisterResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        User user = User.builder()
                .email(request.getEmail())
                .password(passwordConfig.passwordEncoder().encode(request.getPassword()))
                .role(Role.ROLE_USER)
                .build();

        userRepository.save(user);

        return new RegisterResponse("User registered successfully");
    }

    public LoginResponse login(LoginRequest request) {

        Authentication authentication = authenticationManager
                .authenticate(new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword()));

        String accessToken = jwtService.generateAccessToken(request.getEmail());
        String refreshToken = refreshTokenService.createRefreshToken(request.getEmail()).getToken();

        return new LoginResponse(accessToken, refreshToken);
    }

}
