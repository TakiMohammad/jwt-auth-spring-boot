package com.jwtAuth.JWT_AuthSystem.repository;

import com.jwtAuth.JWT_AuthSystem.entity.RefreshToken;
import com.jwtAuth.JWT_AuthSystem.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);

    void deleteByUser(User user); // for login

    void deleteByToken(String token); // for logout
}
