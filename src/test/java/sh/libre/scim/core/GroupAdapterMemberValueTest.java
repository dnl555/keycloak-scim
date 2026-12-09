package sh.libre.scim.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;

import de.captaingoldfish.scim.sdk.common.resources.Group;
import de.captaingoldfish.scim.sdk.client.ScimClientConfig;
import de.captaingoldfish.scim.sdk.client.ScimRequestBuilder;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.TypedQuery;
import sh.libre.scim.jpa.ScimResource;

/**
 * A group member must be referenced by the id the downstream gave that user, the same key the
 * User itself is addressed by. When the IdP later changes its own identifier, sending the new
 * IdP value instead points the membership at a user the downstream does not have.
 */
class GroupAdapterMemberValueTest {

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Map<String, Function<Object[], Object>> answers) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, a) -> {
            var answer = answers.get(m.getName());
            if (answer != null) {
                return answer.apply(a);
            }
            return m.getReturnType().isInstance(p) ? p : null;
        });
    }

    @Test
    void referencesMembersByTheDownstreamKeyNotTheChangedIdpIdentifier() {
        var mapping = new ScimResource();
        mapping.setExternalId("downstream-key");
        var typedQuery = proxy(TypedQuery.class, Map.of("getSingleResult", a -> mapping));
        var em = proxy(EntityManager.class, Map.of("createNamedQuery", a -> typedQuery));
        var jpa = proxy(JpaConnectionProvider.class, Map.of("getEntityManager", a -> em));
        var user = proxy(UserModel.class, Map.of(
                "getId", a -> "kc-user",
                "getUsername", a -> "jdoe",
                "getFirstAttribute", a -> "externalId".equals(a[0]) ? "idp-new-id" : null));
        var users = proxy(UserProvider.class, Map.of("getGroupMembersStream", a -> Stream.of(user)));
        var realm = proxy(RealmModel.class, Map.of("getId", a -> "realm-id"));
        var context = proxy(KeycloakContext.class, Map.of("getRealm", a -> realm));
        var session = proxy(KeycloakSession.class, Map.of(
                "getContext", a -> context,
                "getProvider", a -> jpa,
                "users", a -> users));
        var group = proxy(GroupModel.class, Map.of("getId", a -> "kc-group", "getName", a -> "Approvers"));

        var adapter = new GroupAdapter(session, "component-id");
        adapter.apply(group);
        Group scim = adapter.toSCIM(false);

        assertEquals("downstream-key", scim.getMembers().get(0).getValue().get());
    }

    /**
     * A member the downstream has no user for (never provisioned there) must be left out of the
     * group PATCH, not abort it: otherwise no change to that group ever reaches the downstream.
     */
    @Test
    void groupPatchSkipsMembersWithoutAUserMapping() {
        var mapped = new ScimResource();
        mapped.setExternalId("downstream-a");
        var lastId = new HashMap<String, Object>();
        var typedQuery = (TypedQuery<?>) Proxy.newProxyInstance(TypedQuery.class.getClassLoader(),
                new Class<?>[] {TypedQuery.class}, (p, m, a) -> {
                    if (m.getName().equals("setParameter")) {
                        lastId.put((String) a[0], a[1]);
                        return p;
                    }
                    if (m.getName().equals("getSingleResult")) {
                        if ("kc-a".equals(lastId.get("id"))) {
                            return mapped;
                        }
                        throw new NoResultException();
                    }
                    return null;
                });
        var em = proxy(EntityManager.class, Map.of("createNamedQuery", a -> typedQuery));
        var jpa = proxy(JpaConnectionProvider.class, Map.of("getEntityManager", a -> em));
        var userA = proxy(UserModel.class, Map.of("getId", a -> "kc-a", "getUsername", a -> "alice"));
        var userB = proxy(UserModel.class, Map.of("getId", a -> "kc-b", "getUsername", a -> "bob"));
        var users = proxy(UserProvider.class, Map.of("getGroupMembersStream", a -> Stream.of(userA, userB)));
        var realm = proxy(RealmModel.class, Map.of("getId", a -> "realm-id"));
        var context = proxy(KeycloakContext.class, Map.of("getRealm", a -> realm));
        var session = proxy(KeycloakSession.class, Map.of(
                "getContext", a -> context,
                "getProvider", a -> jpa,
                "users", a -> users));
        var group = proxy(GroupModel.class, Map.of("getId", a -> "kc-group", "getName", a -> "Admins"));

        var adapter = new GroupAdapter(session, "component-id");
        adapter.apply(group);
        var builder = new ScimRequestBuilder("http://downstream.invalid/scim", ScimClientConfig.builder().build());
        var body = adapter.toPatchBuilder(builder, "Groups/g1").getResource().toString();

        assertTrue(body.contains("downstream-a"));
        assertFalse(body.contains("kc-b"));
    }
}
