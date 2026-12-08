package sh.libre.scim.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Proxy;

import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import de.captaingoldfish.scim.sdk.common.resources.User;

/**
 * displayName and active are optional in a SCIM User (RFC 7643). A downstream that leaves them out
 * of its create response must not stop us from storing the link to the resource it created.
 */
class UserAdapterApplyResponseTest {

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, Object... returns) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, a) -> {
            for (Object r : returns) {
                if (m.getReturnType().isInstance(r)) {
                    return r;
                }
            }
            return m.getReturnType() == String.class ? "realm-id" : null;
        });
    }

    private static UserAdapter adapter() {
        var realm = stub(RealmModel.class);
        var context = stub(KeycloakContext.class, realm);
        var session = stub(KeycloakSession.class, context, stub(JpaConnectionProvider.class));
        return new UserAdapter(session, "component-id");
    }

    @Test
    void storesTheDownstreamIdWhenDisplayNameAndActiveAreMissing() {
        var response = User.builder().id("downstream-id-1").userName("jdoe").build();
        var adapter = adapter();

        adapter.apply(response);

        assertEquals("downstream-id-1", adapter.getExternalId());
        assertEquals("jdoe", adapter.getUsername());
    }
}
