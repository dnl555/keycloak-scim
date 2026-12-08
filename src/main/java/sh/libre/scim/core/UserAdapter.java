package sh.libre.scim.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import de.captaingoldfish.scim.sdk.client.ScimRequestBuilder;
import de.captaingoldfish.scim.sdk.client.builder.PatchBuilder;
import de.captaingoldfish.scim.sdk.common.constants.enums.PatchOp;
import de.captaingoldfish.scim.sdk.common.resources.User;
import de.captaingoldfish.scim.sdk.common.resources.multicomplex.Email;
import de.captaingoldfish.scim.sdk.common.resources.complex.Name;
import de.captaingoldfish.scim.sdk.common.resources.multicomplex.PersonRole;
import de.captaingoldfish.scim.sdk.common.resources.complex.Meta;


import org.apache.commons.lang3.StringUtils;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;

public class UserAdapter extends Adapter<UserModel, User> {

    private String username;
    private String displayName;
    private String givenName;
    private String familyName;
    private String email;
    private Boolean active;
    private String[] roles;
    // User's own SCIM externalId attribute (set by the SCIM-inbound client,
    // e.g. Okta's user id). Populated in apply(UserModel). When non-empty,
    // emitted as the outgoing SCIM User.externalId so a downstream that keys
    // users by the upstream identifier (rather than the Keycloak UUID) can
    // correlate. Mirrors the Group.externalId passthrough.
    private String userExternalIdAttr = "";

    public UserAdapter(KeycloakSession session, String componentId) {
        super(session, componentId, "User", Logger.getLogger(UserAdapter.class));
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        if (this.username == null) {
            this.username = username;
        }
    }

    public String getGivenName() {
        return givenName;
    }

    public void setGivenName(String givenName) {
        this.givenName = givenName;
    }

    public String getFamilyName() {
        return familyName;
    }

    public void setFamilyName(String familyName) {
        this.familyName = familyName;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        if (this.displayName == null) {
            this.displayName = displayName;
        }
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        if (this.email == null) {
            this.email = email;
        }
    }

    public Boolean getActive() {
        return active;
    }

    public void setActive(Boolean active) {
        if (this.active == null) {
            this.active = active;
        }
    }

    public String[] getRoles() {
        return roles;
    }

    public void setRoles(String[] roles) {
        this.roles = roles;
    }

    @Override
    public Class<User> getResourceClass() {
        return User.class;
    }

    @Override
    public void apply(UserModel user) {
        setId(user.getId());
        setUsername(user.getUsername());
        setGivenName(user.getFirstName());
        setFamilyName(user.getLastName());
        var displayName = String.format("%s %s", StringUtils.defaultString(user.getFirstName()),
                StringUtils.defaultString(user.getLastName())).trim();
        if (StringUtils.isEmpty(displayName)) {
            displayName = user.getUsername();
        }
        setDisplayName(displayName);
        setEmail(user.getEmail());
        setActive(user.isEnabled());
        // Carry the SCIM externalId attribute set by inbound SCIM (Okta,
        // Entra, etc. write their own identifier here) so outbound payloads
        // emit it as the SCIM "id" field. Matches v1.0-patch.3 for Group
        // members where externalId becomes members[].value, so downstreams
        // index Users and Groups by the same upstream identifier.
        // Keycloak 26 user profile fields may store the attribute either as
        // the bare "externalId" key (when declared on the realm's User
        // Profile) or as the SCIM-namespaced key (default unmanaged path).
        String userExternalId = user.getFirstAttribute("externalId");
        if (StringUtils.isEmpty(userExternalId)) {
            userExternalId = user.getFirstAttribute(
                "urn:ietf:params:scim:schemas:core:2.0:User:externalId");
        }
        this.userExternalIdAttr = StringUtils.defaultString(userExternalId);
        if (StringUtils.isNotEmpty(userExternalId)) {
            setExternalId(userExternalId);
        }
        var rolesSet = new HashSet<String>();
        user.getGroupsStream().flatMap(g -> g.getRoleMappingsStream())
                .filter(r -> "true".equals(r.getFirstAttribute("scim"))).map(r -> r.getName())
                .forEach(r -> rolesSet.add(r));

        user.getRoleMappingsStream().filter(r -> {
            var attr = r.getFirstAttribute("scim");
            if (attr == null) {
                return false;
            }
            return "true".equals(attr);
        }).map(r -> r.getName()).forEach(r -> rolesSet.add(r));

        var roles = new String[rolesSet.size()];
        rolesSet.toArray(roles);
        setRoles(roles);
        this.skip = StringUtils.equals(user.getFirstAttribute("scim-skip"), "true");
    }

    @Override
    public void apply(User user) {
        setExternalId(user.getId().get());
        setUsername(user.getUserName().get());
        // Optional per RFC 7643; some downstreams leave them out of the create response.
        user.getDisplayName().ifPresent(this::setDisplayName);
        user.isActive().ifPresent(this::setActive);
        if (user.getEmails().size() > 0) {
            setEmail(user.getEmails().get(0).getValue().get());
        }
    }

    /**
     * Which identifier to put in the outgoing externalId.
     *
     * Once the downstream has assigned a key it is how the resource is addressed, so it wins:
     * sending a different value asks the downstream to re-key, which it refuses. Before that
     * key exists we send the IdP's own identifier so the downstream can correlate, and if the
     * user never came through SCIM at all we fall back to the local id.
     *
     * @param downstreamKey key the downstream assigned, from the stored mapping
     * @param idpIdentifier externalId the IdP currently sends
     * @param localId       Keycloak user id
     * @return identifier to send
     */
    public static String resolveExternalId(String downstreamKey, String idpIdentifier, String localId) {
        if (StringUtils.isNotEmpty(downstreamKey)) {
            return downstreamKey;
        }
        if (StringUtils.isNotEmpty(idpIdentifier)) {
            return idpIdentifier;
        }
        return localId;
    }

    /**
     * True when the IdP has started sending a different identifier than the one the downstream is
     * keyed by. Worth surfacing: the push still succeeds, but the two systems now disagree about
     * who this user is, and only a human can decide whether a re-provision is wanted.
     */
    public static boolean identifierDiverged(String downstreamKey, String idpIdentifier) {
        return StringUtils.isNotEmpty(downstreamKey)
            && StringUtils.isNotEmpty(idpIdentifier)
            && !downstreamKey.equals(idpIdentifier);
    }

    @Override
    public User toSCIM(Boolean addMeta) {
        var user = new User();
        if (identifierDiverged(externalId, userExternalIdAttr)) {
            LOGGER.warnf(
                "user %s: IdP now sends externalId %s but the downstream resource is keyed by %s;"
                + " keeping the downstream key. Re-keying needs the resource recreated downstream.",
                id, userExternalIdAttr, externalId);
        }
        user.setExternalId(resolveExternalId(externalId, userExternalIdAttr, id));
        user.setUserName(username);
        user.setId(externalId);
        user.setDisplayName(displayName);
        Name name = new Name();
        name.setGivenName(givenName);
        name.setFamilyName(familyName);
        user.setName(name);
        var emails = new ArrayList<Email>();
        if (email != null) {
            emails.add(
                Email.builder().value(getEmail()).build());
        }
        user.setEmails(emails);
        user.setActive(active);
        if (addMeta) {
            var meta = new Meta();
            try {
                var uri = new URI("Users/" + externalId);
              meta.setLocation(uri.toString());
            } catch (URISyntaxException e) {
            }
            user.setMeta(meta);
        }
        List<PersonRole> roles = new ArrayList<PersonRole>();
        for (var r : this.roles) {
            var role = new PersonRole();
            role.setValue(r);
            roles.add(role);
        }
        user.setRoles(roles);
        return user;
    }

    @Override
    public void createEntity() throws Exception {
        if (StringUtils.isEmpty(username)) {
            throw new Exception("can't create user with empty username");
        }
        var user = session.users().addUser(realm, username);
        user.setEmail(email);
        user.setEnabled(active);
        this.id = user.getId();
    }

    @Override
    public Boolean entityExists() {
        if (this.id == null) {
            return false;
        }
        var user = session.users().getUserById(realm, id);
        if (user != null) {
            return true;
        }
        return false;
    }

    @Override
    public Boolean tryToMap() {
        UserModel sameUsernameUser = null;
        UserModel sameEmailUser = null;
        if (username != null) {
            sameUsernameUser = session.users().getUserByUsername(realm, username);
        }
        if (email != null) {
            sameEmailUser = session.users().getUserByEmail(realm, email);
        }
        if ((sameUsernameUser != null && sameEmailUser != null)
                && (sameUsernameUser.getId() != sameEmailUser.getId())) {
            LOGGER.warnf("found 2 possible users for remote user %s %s", username, email);
            return false;
        }
        if (sameUsernameUser != null) {
            this.id = sameUsernameUser.getId();
            return true;
        }
        if (sameEmailUser != null) {
            this.id = sameEmailUser.getId();
            return true;
        }
        return false;
    }

    @Override
    public Stream<UserModel> getResourceStream() {
        return this.session.users().searchForUserStream(this.session.getContext().getRealm(), Map.of(UserModel.ENABLED, "true"));
    }

    @Override
    public Boolean skipRefresh() {
        return "admin".equals(getUsername());
    }
    @Override
    public PatchBuilder<User> toPatchBuilder(ScimRequestBuilder scimRequestBuilder, String url) {
        var emails = new ArrayList<Email>();
        if (email != null) {
            emails.add(
                Email.builder().value(getEmail()).build());
        }
        PatchBuilder<User> patchBuilder;
        patchBuilder = scimRequestBuilder.patch(url, User.class);
        patchBuilder.addOperation()
                      .path("active")
                      .op(PatchOp.REPLACE)
                      .value(active.toString())
                      .next()
                      .path("userName")
                      .op(PatchOp.REPLACE)
                      .value(username)
                      .next()
                      .path("displayName")
                      .op(PatchOp.REPLACE)
                      .value(displayName)
                    .build();

        return patchBuilder;
    }
}
