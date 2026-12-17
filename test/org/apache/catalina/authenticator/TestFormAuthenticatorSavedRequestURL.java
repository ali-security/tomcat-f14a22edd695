/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL a FORM authentication redirects to after a successful login must
 * never be protocol relative (CVE-2023-41080).
 */
public class TestFormAuthenticatorSavedRequestURL {

    @Test
    public void testNormalPath() {
        doTest("/app/page", null, "/app/page");
    }

    @Test
    public void testNormalPathWithQueryString() {
        doTest("/app/page", "a=b", "/app/page?a=b");
    }

    @Test
    public void testDoubleSlash() {
        doTest("//evil.com/path", null, "/evil.com/path");
    }

    @Test
    public void testManySlashesWithQueryString() {
        doTest("////evil.com", "a=b", "/evil.com?a=b");
    }

    @Test
    public void testSlashBackslash() {
        doTest("/\\evil.com", null, "/evil.com");
    }

    @Test
    public void testBackslashOnly() {
        doTest("\\\\evil.com", null, "/evil.com");
    }

    @Test
    public void testNoSavedRequest() {
        Session session = new StandardSession(null);
        Assert.assertNull(new FormAuthenticator().savedRequestURL(session));
    }


    private void doTest(String requestURI, String queryString, String expected) {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);
        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        Assert.assertEquals(expected, new FormAuthenticator().savedRequestURL(session));
    }
}
