#pragma once

#include <algorithm>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "../../IProfile.h"
#include "../../../Engine/OffsetFinder/Layouts.h"
#include "../../../Utils/Utils.h"

class FortAndroidProfile : public IProfile
{
public:
	FortAndroidProfile() = default;

	std::vector<std::string> GetSupportedGames() const override
	{
		return {"com.epicgames.fortnite"};
	}

	bool ForceSuspendTarget() const override
	{
		return true;
	}

	uintptr_t GetGObjects() const override
	{
		return GetModuleBase() + kGUObjectArrayRva;
	}

	uintptr_t GetGNames() const override
	{
		return GetModuleBase() + kNamePoolDataRva;
	}

	bool ResolveGObjectsLayout(uintptr_t ObjectsPtr, std::unique_ptr<IObjectsLayout>& Out, std::string* OutError = nullptr) const override
	{
		Out.reset();

		auto Layout                 = std::make_unique<FChunkedUObjectArrayLayout>();
		Layout->Objects             = 0x40;
		Layout->MaxElements         = 0x48;
		Layout->NumElements         = 0x50;
		Layout->ElementsPerChunk    = 0x10000;
		Layout->FUObjectItem.Object = 0x0;
		Layout->FUObjectItem.Size   = 0x18;

		const LayoutDetection::FObjectsTestResult Test = LayoutDetection::TestObjectsLayout(ObjectsPtr, Layout.get());

		MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "ResolveGObjectsLayout: Pinned layout {} ({:.1f}%): {}\n", Test.bValid ? "accepted" : "rejected", Test.Confidence * 100.0, Test.Summary);

		if (!Test.bValid)
		{
			if (OutError)
			{
				*OutError = Test.Summary;
				for (const std::string& Line : Test.Details)
					OutError->append("\n").append(Line);
			}

			return false;
		}

		Out = std::move(Layout);
		return true;
	}

	bool ResolveGNamesLayout(uintptr_t NamesPtr, std::unique_ptr<INamesLayout>& Out, std::string* OutError = nullptr) const override
	{
		Out.reset();
		((void)NamesPtr);
		((void)OutError);

		if (MD7::Globals::GMemory->GetProcessID() != getpid())
		{
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Error, "FortAndroidProfile::ResolveGNamesLayout: Requires the injected library build, the executable cannot decode name chunks.\n");
			return false;
		}

		auto Layout           = std::make_unique<FNamePoolLayout>();
		Layout->BlocksBit     = 0x10;
		Layout->MaxChunkIndex = 0x38;
		Layout->ByteCursor    = 0x3C;
		Layout->Blocks        = 0x40;

		Layout->FNameEntry.Stride    = 0x2;
		Layout->FNameEntry.Header    = 0x0;
		Layout->FNameEntry.String    = 0x2;
		Layout->FNameEntry.GetIsWide = [](uint16 Header)
		{ return (Header & kWideMask) != 0; };
		Layout->FNameEntry.GetLength = [](uint16 Header)
		{ return static_cast<int32>((Header & kLengthMask) ^ kLengthXor); };
		Layout->FNameEntry.WideMask          = kWideMask;
		Layout->FNameEntry.LengthShift       = -1;
		Layout->FNameEntry.LengthMask        = -1;
		Layout->FNameEntry.RedirectBaseIndex = kRedirectBase;
		Layout->FNameEntry.RedirectNumber    = kRedirectNumber;

		// Redirect: header + base index + number. Wide: chars inline. Narrow: header + chunk slot + chunk offset.
		Layout->FNameEntry.GetEntryByteSize = [](uint16, int32 NameLen, bool bIsWide) -> int32
		{
			if (NameLen == 0)
				return kRedirectNumber + static_cast<int32>(sizeof(int32));

			return bIsWide ? 2 + NameLen * 2 : 6;
		};

		Out = std::move(Layout);
		return true;
	}

	void OverrideDecryptCallbacks(FDecryptCallbacks& Callbacks) const override
	{
		// Narrow entries hold a chunk slot and offset instead of characters, which live in a compressed chunk.
		Callbacks.String.UTF8 = [](uintptr_t Address, int32 Length) -> std::string
		{
			const uint16 Slot   = MD7::Globals::GMemory->Read<uint16>(Address);
			const uint16 Offset = MD7::Globals::GMemory->Read<uint16>(Address + sizeof(uint16));

			std::string Chars;
			return ReadNarrowChars(Slot, Offset, Length, Chars) ? Chars : std::string();
		};

		Callbacks.Statics.GWorld = [](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return static_cast<uintptr_t>(Context.RawValue * kMul64 + 0x02E99A0CA1235F22ULL);
		};

		Callbacks.FName.CompIdx = [](const FDecryptContext<int32>& Context) -> int32
		{
			return static_cast<int32>(DecodeKeyed(static_cast<uint32>(Context.RawValue), kCompIdxAdd));
		};

		Callbacks.UObject.Index = [](const FDecryptContext<int32>& Context) -> int32
		{
			return static_cast<int32>(static_cast<uint32>(Context.RawValue) * kMul32 - 2098599380u);
		};

		Callbacks.UStruct.Size = [](const FDecryptContext<int32>& Context) -> int32
		{
			return static_cast<int32>(static_cast<uint32>(Context.RawValue) * kMul32 + 0xCA266FF5u);
		};

		Callbacks.UFunction.NumParams = [](const FDecryptContext<uint8>& Context) -> uint8
		{
			const uint32 Raw = MD7::Globals::GMemory->Read<uint32>(Context.Address);
			return static_cast<uint8>((Raw - 14u) * kInverse9);
		};

		Callbacks.UFunction.ParamSize = [](const FDecryptContext<uint16>& Context) -> uint16
		{
			return static_cast<uint16>((Context.RawValue - 0xF6E2u) * kInverseParamSizeMul);
		};

		Callbacks.UClass.CastFlags = [](const FDecryptContext<EClassCastFlags>& Context) -> EClassCastFlags
		{
			return static_cast<EClassCastFlags>((static_cast<uint64>(Context.RawValue) - 0x94C28317ULL) * kMul64);
		};

		Callbacks.Property.PropertyFlags = [](const FDecryptContext<EPropertyFlags>& Context) -> EPropertyFlags
		{
			return static_cast<EPropertyFlags>((static_cast<uint64>(Context.RawValue) - 0x171533ECULL) * kMul64);
		};

		Callbacks.ChunkedObjects.Objects = [](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return static_cast<uintptr_t>(Context.RawValue * kMul64 + 0x7C8DD59B54E6ECB7ULL);
		};

		Callbacks.ChunkedObjects.MaxElements = [](const FDecryptContext<int32>& Context) -> int32
		{
			return static_cast<int32>(static_cast<uint32>(Context.RawValue) * kMul32 - 1525771537u);
		};

		Callbacks.ChunkedObjects.NumElements = [](const FDecryptContext<int32>& Context) -> int32
		{
			return static_cast<int32>(static_cast<uint32>(Context.RawValue) * kMul32 + 1954869805u);
		};

		Callbacks.ChunkedObjects.FUObjectItem.Object = [](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			const uint32 LowRaw = MD7::Globals::GMemory->Read<uint32>(Context.Address + sizeof(uint64));

			if (Context.RawValue == 0 && LowRaw == 0)
				return 0;

			const uint64 Low = LowRaw * kMul32 + 1162818110u;
			return static_cast<uintptr_t>(((static_cast<uint64>(Context.RawValue) & 0x3FFF00000000ULL) | static_cast<uint32>(Low)) << 3);
		};
	}

	FNumberedNameRedirect ResolveNumberedNameRedirect(uintptr_t NamesPtr, const std::unique_ptr<INamesLayout>& NamesLayout, uintptr_t NameEntry) const override
	{
		((void)NamesPtr);
		((void)NamesLayout);

		FNumberedNameRedirect Result;
		Result.BaseIndex = static_cast<int32>(DecodeKeyed(MD7::Globals::GMemory->Read<uint32>(NameEntry + kRedirectBase), kCompIdxAdd));
		Result.Number    = static_cast<int32>(DecodeKeyed(MD7::Globals::GMemory->Read<uint32>(NameEntry + kRedirectNumber), kNumberAdd));
		return Result;
	}

	void OverrideSettings(FSettings& Settings) const override
	{
		FSettings::CppGenerator::FEngineFieldAccessors& Accessors = Settings.CppGenerator.EngineFieldAccessors;

		Accessors.FName.CompIdx = fmt::format(R"({{
	if (ComparisonIndex == 0)
		return 0;

	const uint32 Result = static_cast<uint32>(ComparisonIndex) * 0x{0:X}u + 0x{1:X}u;
	return static_cast<int32>(Result != 0 ? Result : 0x{1:X}u);
}})",
		                                      kMul32,
		                                      kCompIdxAdd);

		Accessors.UObject.Index = fmt::format(R"({{
	return static_cast<int32>(static_cast<uint32>(Index) * 0x{:X}u - 2098599380u);
}})",
		                                      kMul32);

		Accessors.UStruct.Size = fmt::format(R"({{
	return static_cast<int32>(static_cast<uint32>(Size) * 0x{:X}u + 0xCA266FF5u);
}})",
		                                     kMul32);

		Accessors.UFunction.NumParams = fmt::format(R"({{
	const uint32 Raw = *reinterpret_cast<const uint32*>(&NumParams);
	return static_cast<uint8>((Raw - 14u) * 0x{:X}u);
}})",
		                                            kInverse9);

		Accessors.UFunction.ParamSize = fmt::format(R"({{
	return static_cast<uint16>((ParamSize - 0xF6E2u) * 0x{:X}u);
}})",
		                                            kInverseParamSizeMul);

		Accessors.UClass.CastFlags = fmt::format(R"({{
	return static_cast<EClassCastFlags>((static_cast<uint64>(CastFlags) - 0x94C28317ULL) * 0x{:X}ULL);
}})",
		                                         kMul64);

		Accessors.Property.PropertyFlags = fmt::format(R"({{
	return (static_cast<uint64>(PropertyFlags) - 0x171533ECULL) * 0x{:X}ULL;
}})",
		                                               kMul64);

		Accessors.ChunkedObjects.Objects = fmt::format(R"({{
	return reinterpret_cast<FUObjectItem**>(reinterpret_cast<uintptr_t>(Objects) * 0x{:X}ULL + 0x7C8DD59B54E6ECB7ULL);
}})",
		                                               kMul64);

		Accessors.ChunkedObjects.NumElements = fmt::format(R"({{
	return static_cast<int32>(static_cast<uint32>(NumElements) * 0x{:X}u + 1954869805u);
}})",
		                                                   kMul32);

		Accessors.ChunkedObjects.MaxElements = fmt::format(R"({{
	return static_cast<int32>(static_cast<uint32>(MaxElements) * 0x{:X}u - 1525771537u);
}})",
		                                                   kMul32);

		Accessors.ChunkedObjects.FUObjectItem.Object = fmt::format(R"({{
	const uint64 High   = reinterpret_cast<uint64>(Object);
	const uint32 LowRaw = *reinterpret_cast<const uint32*>(reinterpret_cast<const uint8*>(this) + 0x8);

	if (High == 0 && LowRaw == 0)
		return nullptr;

	const uint32 Low = LowRaw * 0x{:X}u + 1162818110u;
	return reinterpret_cast<class UObject*>(((High & 0x3FFF00000000ULL) | Low) << 3);
}})",
		                                                           kMul32);

		Settings.CppGenerator.DecryptionUtils.DecryptGWorldFuncBody = fmt::format(R"({{
	if (!WorldPtr)
		return 0;

	return static_cast<uintptr_t>(WorldPtr * 0x{:X}ULL + 0x02E99A0CA1235F22ULL);
}}
)",
		                                                                          kMul64);

		Settings.CppGenerator.InSDKUtils.GetNameByIndexFuncBody = GetNameByIndexBody();
		Settings.CppGenerator.BasicCppIncludes                  = "#include <mutex>\n#include <unordered_map>\n#include <vector>\n\n#include <sys/uio.h>\n#include <unistd.h>\n";
	}

private:
	// Module-relative addresses of v44.10 build.
	static constexpr uintptr_t kDecompressFnRva   = 0xBBAD9C0;
	static constexpr uintptr_t kDecompressCtxRva  = 0x19D6EFE8;
	static constexpr uintptr_t kGUObjectArrayRva  = 0x19F04EC0;
	static constexpr uintptr_t kNamePoolDataRva   = 0x19DCE400;
	static constexpr uintptr_t kNameChunkTableRva = 0x19DDE4F8;

	// The game scrambles 32-bit values with one multiplier and a per-field addend.
	static constexpr uint32 kMul32 = 2097998961u;

	// Modular inverses of 9 (mod 2^32) and 14679 (mod 2^16).
	static constexpr uint32 kInverse9            = 0x38E38E39u;
	static constexpr uint32 kInverseParamSizeMul = 0xC267u;
	static constexpr uint64 kMul64               = 0xCF9D5A46BC38A3ULL;

	static constexpr uint32 kCompIdxAdd = static_cast<uint32>(-56018010);
	static constexpr uint32 kNumberAdd  = static_cast<uint32>(-0x6F6A485A);

	// Name chunk handle word: bits 0-47 pointer, 48-54 refcount, 55 compressed.
	static constexpr uint64 kChunkCompressedBit = 1ULL << 55;
	static constexpr uint64 kChunkPtrMask       = 0xFF00FFFFFFFFFFFFULL;
	static constexpr int32 kChunkCompressedSize = 0x10;
	static constexpr int32 kChunkSize           = 0x4000;
	static constexpr int32 kMaxChunkSlots       = 0x10000;

	static constexpr uint16 kWideMask      = 0x8000;
	static constexpr uint16 kLengthMask    = 0x3FF;
	static constexpr uint16 kLengthXor     = 0x5F;
	static constexpr int32 kRedirectBase   = 2;
	static constexpr int32 kRedirectNumber = 6;

	static uintptr_t GetModuleBase()
	{
		return MD7::Globals::GMemory->GetUnrealModule().GetBase();
	}

	/// @brief A non-zero value decodes to Raw * kMul32 + Add; a result of zero is replaced by Add itself.
	static uint32 DecodeKeyed(uint32 Raw, uint32 Add)
	{
		if (Raw == 0)
			return 0;

		const uint32 Result = Raw * kMul32 + Add;
		return Result != 0 ? Result : Add;
	}

	// Chunks are immutable once filled, so each is decoded once.
	static std::unordered_map<uint32, std::vector<uint8>>& ChunkCache()
	{
		static std::unordered_map<uint32, std::vector<uint8>> Cache;
		return Cache;
	}

	/// @brief The 0x4000 plain bytes of name chunk @p Slot, or nullptr.
	static const std::vector<uint8>* LoadChunk(uint32 Slot, bool bReload)
	{
		std::unordered_map<uint32, std::vector<uint8>>& Cache = ChunkCache();

		if (bReload)
			Cache.erase(Slot);

		const auto Found = Cache.find(Slot);
		if (Found != Cache.end())
			return &Found->second;

		if (Slot >= static_cast<uint32>(kMaxChunkSlots))
			return nullptr;

		const uintptr_t HandleSlot = GetModuleBase() + kNameChunkTableRva + (Slot + 1) * sizeof(uintptr_t);
		if (!MD7::Globals::GMemory->IsAddressReadable(HandleSlot, sizeof(uintptr_t)))
			return nullptr;

		const uintptr_t Handle = MD7::Globals::GMemory->Read<uintptr_t>(HandleSlot);
		if (Handle == 0 || !MD7::Globals::GMemory->IsAddressReadable(Handle, kChunkCompressedSize + sizeof(uint32)))
			return nullptr;

		const uint64 Word         = MD7::Globals::GMemory->Read<uint64>(Handle);
		const uintptr_t ChunkData = Word & kChunkPtrMask;
		std::vector<uint8> Plain(kChunkSize);

		if (ChunkData == 0)
			return nullptr;

		if (Word & kChunkCompressedBit)
		{
			const uint32 CompressedSize = MD7::Globals::GMemory->Read<uint32>(Handle + kChunkCompressedSize);
			if (CompressedSize == 0 || CompressedSize > kChunkSize * 2)
				return nullptr;

			std::vector<uint8> Compressed(CompressedSize);
			if (MD7::Globals::GMemory->ReadBytes(ChunkData, Compressed.data(), CompressedSize) != CompressedSize)
				return nullptr;

			// The game's own decoder; its context is a struct embedded in the module, not a pointer.
			using FDecompressFn            = uint64 (*)(void* Context, const void* Src, int64 SrcSize, void* Dst, uint64 DstSize);
			const FDecompressFn Decompress = reinterpret_cast<FDecompressFn>(GetModuleBase() + kDecompressFnRva);

			if (Decompress(reinterpret_cast<void*>(GetModuleBase() + kDecompressCtxRva), Compressed.data(), CompressedSize, Plain.data(), kChunkSize) != static_cast<uint64>(kChunkSize))
				return nullptr;
		}
		else if (MD7::Globals::GMemory->ReadBytes(ChunkData, Plain.data(), kChunkSize) != static_cast<size_t>(kChunkSize))
		{
			return nullptr;
		}

		return &(Cache[Slot] = std::move(Plain));
	}

	/// @brief Reads @p Length characters at @p Offset of chunk @p Slot.
	static bool ReadNarrowChars(uint16 Slot, uint16 Offset, int32 Length, std::string& Out)
	{
		if (Offset + Length > kChunkSize)
			return false;

		// Names are printable, so a zero byte means the cached copy predates this name.
		for (const bool bReload : {false, true})
		{
			const std::vector<uint8>* Chunk = LoadChunk(Slot, bReload);
			if (!Chunk)
				return false;

			const uint8* Chars = Chunk->data() + Offset;
			if (std::find(Chars, Chars + Length, 0) == Chars + Length)
			{
				Out.assign(reinterpret_cast<const char*>(Chars), Length);
				return true;
			}
		}

		return false;
	}

	// Name chunks are compressed, so they can only be read by running the game's decoder inside the game.
	/// @brief The SDK's name lookup: the same chunk decoding as ReadNarrowChars, run inside the game.
	static std::string GetNameByIndexBody()
	{
		std::string Body = R"({
	/* Narrow entries hold a chunk slot and offset instead of characters; the game may keep the chunk compressed. */
	struct FNameDecoder
	{
		static uint32 DecodeKeyed(uint32 Raw, uint32 Add)
		{
			if (Raw == 0)
				return 0;

			const uint32 Result = Raw * $MUL32$u + Add;
			return Result != 0 ? Result : Add;
		}

		/* Copies through the kernel, so memory the game frees meanwhile reads as a failure instead of a fault. */
		static bool SafeCopy(void* Dst, uintptr_t Src, size_t Size)
		{
			iovec Local{Dst, Size};
			iovec Remote{reinterpret_cast<void*>(Src), Size};
			return process_vm_readv(getpid(), &Local, 1, &Remote, 1, 0) == static_cast<ssize_t>(Size);
		}

		static bool LoadChunk(uint32 Slot, std::vector<uint8>& Out)
		{
			const uintptr_t Base = GetImageBase();

			uintptr_t Handle = 0;
			if (!SafeCopy(&Handle, Base + $CHUNK_TABLE$ + (Slot + 1) * sizeof(uintptr_t), sizeof(Handle)) || !Handle)
				return false;

			uint64 Word           = 0;
			uint32 CompressedSize = 0;
			if (!SafeCopy(&Word, Handle, sizeof(Word)) || !SafeCopy(&CompressedSize, Handle + $COMPRESSED_SIZE$, sizeof(CompressedSize)))
				return false;

			const uintptr_t Data = static_cast<uintptr_t>(Word & $PTR_MASK$ULL);
			if (!Data)
				return false;

			Out.assign($CHUNK_SIZE$, 0);

			if ((Word & $COMPRESSED_BIT$ULL) == 0)
				return SafeCopy(Out.data(), Data, $CHUNK_SIZE$);

			if (CompressedSize == 0 || CompressedSize > 2 * $CHUNK_SIZE$)
				return false;

			std::vector<uint8> Compressed(CompressedSize);
			if (!SafeCopy(Compressed.data(), Data, CompressedSize))
				return false;

			/* The game's own decoder; its context is a struct inside the module, not a pointer. */
			using FDecompressFn = uint64 (*)(void* Context, const void* Src, int64 SrcSize, void* Dst, uint64 DstSize);
			const FDecompressFn Decompress = reinterpret_cast<FDecompressFn>(Base + $DECOMPRESS$);

			return Decompress(reinterpret_cast<void*>(Base + $DECOMPRESS_CTX$), Compressed.data(), CompressedSize, Out.data(), $CHUNK_SIZE$) == $CHUNK_SIZE$;
		}

		static std::string ReadNarrow(uint16 Slot, uint16 Offset, int32 Length)
		{
			if (Offset + Length > $CHUNK_SIZE$)
				return "";

			static std::mutex Lock;
			static std::unordered_map<uint32, std::vector<uint8>> Cache;

			std::lock_guard<std::mutex> Guard(Lock);

			/* Names are printable, so a zero byte means the cached copy predates this name. */
			for (int32 Attempt = 0; Attempt < 2; Attempt++)
			{
				std::unordered_map<uint32, std::vector<uint8>>::iterator Found = Cache.find(Slot);

				if (Found == Cache.end() || Attempt == 1)
				{
					std::vector<uint8> Chunk;
					if (!LoadChunk(Slot, Chunk))
						return "";

					Found = Cache.insert_or_assign(Slot, std::move(Chunk)).first;
				}

				const uint8* Chars = Found->second.data() + Offset;

				if (std::memchr(Chars, 0, Length) == nullptr)
					return std::string(reinterpret_cast<const char*>(Chars), Length);
			}

			return "";
		}
	};

	FNamePool* Names = reinterpret_cast<FNamePool*>(GetGNames());

	if (!Names || Index < 0)
		return "";

	const int32 ChunkIdx = Index >> FNamePool::BlocksBit;
	const int32 InChunk  = Index & ((1 << FNamePool::BlocksBit) - 1);

	/* Blocks past the allocator's current one were never handed out. */
	if (ChunkIdx > Names->GetMaxChunkIndex())
		return "";

	const uint8* Block = Names->GetBlocks()[ChunkIdx];

	if (!Block)
		return "";

	const uintptr_t Entry = reinterpret_cast<uintptr_t>(Block + InChunk * FNameEntry::Stride);

	uint16 Header = 0;
	if (!FNameDecoder::SafeCopy(&Header, Entry, sizeof(Header)))
		return "";

	const int32 Length = (Header & $LENGTH_MASK$) ^ $LENGTH_XOR$;

	/* A zero length marks a numbered entry: the base entry's index and a Number, not characters. */
	if (Length == 0)
	{
		uint32 Raw[2] = {};
		if (!FNameDecoder::SafeCopy(Raw, Entry + $REDIRECT_BASE$, sizeof(Raw)))
			return "";

		const int32 BaseIndex = static_cast<int32>(FNameDecoder::DecodeKeyed(Raw[0], $COMPIDX_ADD$u));
		const int32 Number    = static_cast<int32>(FNameDecoder::DecodeKeyed(Raw[1], $NUMBER_ADD$u));

		if (BaseIndex == Index)
			return "";

		const std::string BaseName = GetNameByIndex(BaseIndex);

		if (BaseName.empty())
			return "";

		/* The engine stores Number as the suffix plus one, with 0 meaning "no suffix". */
		return Number > 0 ? BaseName + "_" + std::to_string(Number - 1) : BaseName;
	}

	if ((Header & $WIDE_MASK$) != 0)
	{
		uint8 Wide[0x800]{};
		const int32 Clamped = Length < 0x400 ? Length : 0x400;

		if (!FNameDecoder::SafeCopy(Wide, Entry + sizeof(uint16), Clamped * EngineInfo::TCharSize))
			return "";

		return DecodeNameString(Wide, Clamped, EngineInfo::TCharSize, false);
	}

	uint16 Location[2] = {};
	if (!FNameDecoder::SafeCopy(Location, Entry + sizeof(uint16), sizeof(Location)))
		return "";

	return FNameDecoder::ReadNarrow(Location[0], Location[1], Length);
}
)";

		Utils::String::ReplaceAll(Body, "$MUL32$", fmt::format("0x{:X}", kMul32));
		Utils::String::ReplaceAll(Body, "$CHUNK_TABLE$", fmt::format("0x{:X}", kNameChunkTableRva));
		Utils::String::ReplaceAll(Body, "$COMPRESSED_SIZE$", fmt::format("0x{:X}", kChunkCompressedSize));
		Utils::String::ReplaceAll(Body, "$PTR_MASK$", fmt::format("0x{:X}", kChunkPtrMask));
		Utils::String::ReplaceAll(Body, "$COMPRESSED_BIT$", fmt::format("0x{:X}", kChunkCompressedBit));
		Utils::String::ReplaceAll(Body, "$CHUNK_SIZE$", fmt::format("0x{:X}", kChunkSize));
		Utils::String::ReplaceAll(Body, "$DECOMPRESS$", fmt::format("0x{:X}", kDecompressFnRva));
		Utils::String::ReplaceAll(Body, "$DECOMPRESS_CTX$", fmt::format("0x{:X}", kDecompressCtxRva));
		Utils::String::ReplaceAll(Body, "$LENGTH_MASK$", fmt::format("0x{:X}", kLengthMask));
		Utils::String::ReplaceAll(Body, "$LENGTH_XOR$", fmt::format("0x{:X}", kLengthXor));
		Utils::String::ReplaceAll(Body, "$REDIRECT_BASE$", fmt::format("0x{:X}", kRedirectBase));
		Utils::String::ReplaceAll(Body, "$COMPIDX_ADD$", fmt::format("0x{:X}", kCompIdxAdd));
		Utils::String::ReplaceAll(Body, "$NUMBER_ADD$", fmt::format("0x{:X}", kNumberAdd));
		Utils::String::ReplaceAll(Body, "$WIDE_MASK$", fmt::format("0x{:X}", kWideMask));

		return Body;
	}
};
