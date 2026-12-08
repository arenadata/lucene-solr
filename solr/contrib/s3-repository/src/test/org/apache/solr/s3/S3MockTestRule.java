/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.solr.s3;

import com.adobe.testing.s3mock.junit4.S3MockRule;
import com.carrotsearch.randomizedtesting.rules.SystemPropertiesRestoreRule;
import org.junit.rules.RuleChain;
import org.junit.rules.TestRule;
import org.junit.runner.Description;
import org.junit.runners.model.Statement;
import software.amazon.awssdk.services.s3.S3Client;

/** Starts the embedded S3Mock with the request format that it supports. */
final class S3MockTestRule implements TestRule {
  private final S3MockRule server;

  S3MockTestRule(String bucket, String idleTimeout) {
    server = S3MockRule.builder().silent().withInitialBuckets(bucket)
        .withProperty("spring.autoconfigure.exclude", "org.springframework.boot.autoconfigure.solr.SolrAutoConfiguration")
        .withProperty("spring.jmx.enabled", "false")
        .withProperty("server.jetty.threads.idle-timeout", idleTimeout)
        .build();
  }

  @Override
  public Statement apply(Statement base, Description description) {
    // S3Mock 2.1 stores optional checksum trailers as object data.
    return RuleChain.outerRule(new SystemPropertiesRestoreRule("aws.requestChecksumCalculation", "WHEN_REQUIRED"))
        .around(server).apply(base, description);
  }

  int getHttpPort() {
    return server.getHttpPort();
  }

  S3Client createS3ClientV2() {
    return server.createS3ClientV2();
  }
}
