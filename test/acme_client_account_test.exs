defmodule AcmeClient.AccountTest do
  use ExUnit.Case

  describe "encoding and decoding account keys" do
    test "round trip" do
      account_key_bin =
        "{\"alg\":\"ES256\",\"crv\":\"P-256\",\"d\":\"CBbzro67SpHuMdKDvCdWlAGrVa-FPpFQYZWSPwwiO-4\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"pZdm5JkVjULRH0RyJFxsc8BIXm0bRMHJBsuaN5aeSIA\",\"y\":\"GUWG_WobuxqZj6xpa3FC8zLIAA5UR0nptG3QO3d2dfM\"}"

      account_key = AcmeClient.binary_to_key(account_key_bin)
      assert account_key_bin == AcmeClient.key_to_binary(account_key)
    end
  end
end
