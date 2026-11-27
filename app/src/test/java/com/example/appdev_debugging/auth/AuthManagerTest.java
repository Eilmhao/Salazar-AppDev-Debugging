package com.example.appdev_debugging.auth;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.appdev_debugging.data.InMemoryUserRepository;

import org.junit.Test;

public class AuthManagerTest {

    @Test
    public void mixedCasePasswordLogsIn() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertTrue(auth.register("Demo User", "demo@example.com", "Password123", "Password123").isSuccess());
        assertTrue(auth.login("demo@example.com", "Password123").isSuccess());
    }

    @Test
    public void lowercasePasswordLogsIn() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertTrue(auth.register("Demo User", "demo@example.com", "abc12345", "abc12345").isSuccess());
        assertTrue(auth.login("demo@example.com", "abc12345").isSuccess());
    }

    @Test
    public void wrongCaseIsRejected() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertTrue(auth.register("Demo User", "demo@example.com", "Password123", "Password123").isSuccess());
        assertFalse(auth.login("demo@example.com", "password123").isSuccess());
    }

    @Test
    public void emailMatchingIsCaseInsensitive() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        String password = "abc12345";
        assertTrue(auth.register("Juan", "Juan.DelaCruz@Mail.com", password, password).isSuccess());
        assertTrue(auth.login("Juan.DelaCruz@Mail.com", password).isSuccess());
        assertTrue(auth.login("juan.delacruz@mail.com", password).isSuccess());
        assertFalse(auth.register("Juan", "juan.delacruz@mail.com", password, password).isSuccess());
    }

    @Test
    public void philippineEmailsAreAccepted() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        String password = "abc12345";
        assertTrue(auth.register("Juan", "juan@school.ph", password, password).isSuccess());
        assertTrue(auth.register("Juan", "juan@up.edu.ph", password, password).isSuccess());
    }

    @Test
    public void weakPasswordsAreRejected() {
        AuthManager auth = new AuthManager(new InMemoryUserRepository());
        assertFalse(auth.register("User", "user@example.com", "abcdefgh", "abcdefgh").isSuccess());
        assertFalse(auth.register("User", "user@example.com", "12345678", "12345678").isSuccess());
        assertTrue(auth.register("User", "user@example.com", "abcd1234", "abcd1234").isSuccess());
    }
}