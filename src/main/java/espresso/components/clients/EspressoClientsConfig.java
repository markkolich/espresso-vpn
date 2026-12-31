/*
 * Copyright (c) 2027 Mark S. Kolich
 * https://mark.koli.ch
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without
 * restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following
 * conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 * HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

package espresso.components.clients;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Maps;
import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.EspressoConfig;
import espresso.exceptions.EspressoException;
import org.apache.commons.lang3.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads {@code espresso.clients} and validates it at startup: identities must be unique, and
 * keys long enough that guessing one offline is hopeless.
 */
@Component
public final class EspressoClientsConfig implements ClientsConfig {

    /**
     * A pre-shared key's AUTH value can be attacked offline by anyone who sees one exchange, so
     * keys must carry real entropy. {@code GET /api/v1/psk} makes 256-bit ones.
     */
    private static final int MIN_PSK_BYTES = 20;

    /**
     * RFC 8784 6: a post-quantum preshared key should carry at least 256 bits of entropy.
     */
    private static final int MIN_PPK_BYTES = 32;

    private final List<Client> clients_;
    private final Map<String, Client> byId_;

    @Injectable
    public EspressoClientsConfig(
            final EspressoConfig espressoConfig) {
        final Config config = espressoConfig.getEspressoConfig();
        clients_ = config.getConfigList(CLIENTS_CONFIG_PATH).stream()
                .map(c -> new Client(c.getString(ID_PROP), c.getString(PSK_PROP),
                        c.hasPath(PPK_PROP) ? c.getString(PPK_PROP) : null,
                        !c.hasPath(PPK_REQUIRED_PROP) || c.getBoolean(PPK_REQUIRED_PROP),
                        c.hasPath(ON_DEMAND_PROP) ? c.getBoolean(ON_DEMAND_PROP) : null,
                        c.hasPath(KILL_SWITCH_PROP) ? c.getBoolean(KILL_SWITCH_PROP) : null,
                        c.hasPath(CELLULAR_FALLBACK_PROP) ? c.getBoolean(CELLULAR_FALLBACK_PROP) : null))
                .collect(ImmutableList.toImmutableList());
        final Map<String, Client> byId = Maps.newHashMap();
        for (final Client client : clients_) {
            if (StringUtils.isBlank(client.id())) {
                throw new EspressoException("Every entry in 'espresso.clients' needs an 'id'");
            }

            if (client.psk().getBytes(StandardCharsets.UTF_8).length < MIN_PSK_BYTES) {
                throw new EspressoException("The psk of client '" + client.id() + "' is shorter than "
                        + MIN_PSK_BYTES + " bytes; generate one with GET /espresso/api/v1/psk");
            }

            checkPpk(client);
            if (byId.put(client.id(), client) != null) {
                throw new EspressoException("Duplicate client id in 'espresso.clients': " + client.id());
            }
        }

        byId_ = ImmutableMap.copyOf(byId);
    }

    /**
     * A PPK must be base64 of at least {@link #MIN_PPK_BYTES} random bytes, such as
     * {@code GET /api/v1/psk} makes.
     */
    /* package */ static void checkPpk(
            final Client client) {
        if (client.ppk() == null) {
            return;
        }

        final byte[] ppk;
        try {
            ppk = client.ppkBytes().orElseThrow();
        } catch (final IllegalArgumentException e) {
            throw new EspressoException("The ppk of client '" + client.id() + "' is not base64; generate one with "
                    + "GET /espresso/api/v1/psk", e);
        }

        if (ppk.length < MIN_PPK_BYTES) {
            throw new EspressoException("The ppk of client '" + client.id() + "' is shorter than " + MIN_PPK_BYTES
                    + " bytes (256 bits); generate one with GET /espresso/api/v1/psk");
        }
    }

    @Override
    public List<Client> getClients() {
        return clients_;
    }

    @Override
    public Optional<Client> find(
            final String id) {
        return Optional.ofNullable(byId_.get(id));
    }

}
