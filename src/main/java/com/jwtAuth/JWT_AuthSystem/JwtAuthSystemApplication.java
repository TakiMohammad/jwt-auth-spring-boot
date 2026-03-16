package com.jwtAuth.JWT_AuthSystem;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class JwtAuthSystemApplication {

	public static void main(String[] args) {
		SpringApplication.run(JwtAuthSystemApplication.class, args);
		System.out.println("Hello JWT Authentication System");
	}

}
