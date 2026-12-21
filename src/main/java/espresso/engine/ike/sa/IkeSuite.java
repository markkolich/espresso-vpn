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

package espresso.engine.ike.sa;

import com.google.common.collect.ImmutableList;
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.SaPayload.Transform;

import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The algorithms negotiated for one IKE SA.
 *
 * <p>{@code encryption}: the encryption algorithm. {@code keyBits}: the encryption key length.
 * {@code integrity}: the integrity algorithm; {@link IntegrityAlgorithm#NONE} with AES-GCM.
 * {@code dhGroup}: the Diffie-Hellman group.
 */
public record IkeSuite(
        EncryptionAlgorithm encryption,
        int keyBits,
        IntegrityAlgorithm integrity,
        PrfAlgorithm prf,
        int dhGroup) {

    public IkeSuite {
        checkNotNull(encryption, "Encryption cannot be null.");
        checkNotNull(integrity, "Integrity cannot be null.");
        checkNotNull(prf, "Prf cannot be null.");
    }

    public int encryptionKeyMaterialLength() {
        return encryption.keyMaterialLength(keyBits);
    }

    /**
     * The transforms of the selected proposal, as echoed back to the initiator.
     */
    public List<Transform> transforms() {
        final ImmutableList.Builder<Transform> transforms = ImmutableList.builder();
        transforms.add(encryption.hasKeyLengthAttribute()
                ? Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, encryption.getId(), keyBits)
                : Transform.of(SaPayload.TRANSFORM_ENCR, encryption.getId()));
        transforms.add(Transform.of(SaPayload.TRANSFORM_PRF, prf.getId()));
        if (integrity != IntegrityAlgorithm.NONE) {
            transforms.add(Transform.of(SaPayload.TRANSFORM_INTEG, integrity.getId()));
        }

        transforms.add(Transform.of(SaPayload.TRANSFORM_DH, dhGroup));
        return transforms.build();
    }

    @Override
    public String toString() {
        return encryption + "-" + keyBits + "/" + integrity + "/" + prf + "/DH" + dhGroup;
    }

}
